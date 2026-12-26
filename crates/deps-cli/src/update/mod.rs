//! `deps-cli update`: default-mode planning and plan application.
//!
//! Also hosts the shared plan/outcome types both planners (this module's [`plan_updates`]
//! and [`security`]'s `plan_security_updates`) produce (spec 068, #1329).

pub mod group;
pub mod ignore;
pub mod pr;
pub mod regen;
pub mod run;
pub mod scope;
pub mod security;

#[cfg(test)]
mod group_tests;
#[cfg(all(test, feature = "cargo", feature = "npm", feature = "pypi"))]
mod lens_oracle_tests;
#[cfg(all(test, feature = "npm"))]
mod security_lockfile_fix_tests;

use deps_core::ConcreteVersion;
use deps_core::NormalizeName;
use deps_core::VersionReq;
use deps_core::edit::{
    CooldownHold, EditSpan, HeldFallbackRequest, ManifestEdit, ManifestReparse, PlannedCurrent,
    PlannedUpdate, UnplannableReason, UpdateCandidate, UpdateKind, apply_edits, classify_update,
    dedup_overlapping_edits, held_fallback_updates,
};
use deps_core::lsp_helpers::{
    CooldownBlocker, CooldownDisposition, CooldownPrecedence, EcosystemFormatter,
    FormattedDependency, LatestVerdict, NewestEligible, cooldown_disposition,
};
use deps_core::{FallbackView, NormalizedName, PackageKey, PackageName};
use std::borrow::Cow;
use std::collections::HashMap;

use crate::analyze::ManifestAnalysis;
use ignore::IgnoreRules;

/// A dependency's "current" version for `deps-cli update`'s report.
///
/// Replaces the historical three-way `String`/`""` convention (issue #1593) with an
/// exhaustive state, so an unresolved current version can no longer be silently confused with
/// a resolved empty-string one.
///
/// # Examples
///
/// ```
/// use deps_cli::update::CurrentVersion;
/// use deps_core::ConcreteVersion;
/// use deps_core::edit::UpdateKind;
///
/// let current = CurrentVersion::Resolved(ConcreteVersion::from("1.0.0"));
/// assert_eq!(
///     current.update_kind_to(&ConcreteVersion::from("2.0.0")),
///     UpdateKind::Major
/// );
/// assert_eq!(
///     CurrentVersion::Unknown.update_kind_to(&ConcreteVersion::from("2.0.0")),
///     UpdateKind::Unknown
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurrentVersion {
    /// A lockfile/registry-resolved in-use version.
    Resolved(ConcreteVersion),
    /// No in-use version could be resolved; falls back to the dependency's declared
    /// requirement text — `--security-only` mode (see `security`'s `security_current`), and
    /// default mode for a concrete pin the registry never published
    /// ([`deps_core::edit::PlannedCurrent::Declared`]).
    Declared(VersionReq),
    /// Neither a resolved in-use version nor a declared requirement was available.
    Unknown,
}

impl CurrentVersion {
    /// The `current` of a planned update: [`Self::Resolved`] for a resolved in-use version,
    /// else [`Self::Declared`] for a concrete pin the registry never published (issue #1833 —
    /// `actions/checkout@4.2.2` must render as written, not as an empty column), else
    /// [`Self::Unknown`].
    pub(crate) fn from_planned(planned: &PlannedUpdate) -> Self {
        Self::from_planned_current(&planned.current)
    }

    /// Same as [`Self::from_planned`] for a bare [`PlannedCurrent`].
    fn from_planned_current(current: &PlannedCurrent) -> Self {
        match current {
            PlannedCurrent::Resolved(version) => Self::Resolved(version.clone()),
            PlannedCurrent::Declared(req) => Self::Declared(req.clone()),
            PlannedCurrent::Unresolved => Self::Unknown,
        }
    }

    /// Classifies the update from this current version to `target`.
    ///
    /// [`Self::Declared`] and [`Self::Unknown`] both classify as [`UpdateKind::Unknown`], so a
    /// declared requirement (a range, or an unpublished pin) is never classified as if it were
    /// a resolved version — ignore rules see the same `Unknown` as before #1833.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::update::CurrentVersion;
    /// use deps_core::{ConcreteVersion, VersionReq};
    /// use deps_core::edit::UpdateKind;
    ///
    /// let declared = CurrentVersion::Declared(VersionReq::new("^1.0"));
    /// assert_eq!(
    ///     declared.update_kind_to(&ConcreteVersion::from("2.0.0")),
    ///     UpdateKind::Unknown
    /// );
    /// ```
    #[must_use]
    pub fn update_kind_to(&self, target: &ConcreteVersion) -> UpdateKind {
        match self {
            Self::Resolved(version) => classify_update(version.as_str(), target.as_str()),
            Self::Declared(_) | Self::Unknown => UpdateKind::Unknown,
        }
    }

    /// Renders this version for the `--format json`/`table` wire boundary — [`Self::Unknown`]
    /// renders as an empty string, matching this field's pre-#1593 `""` convention.
    ///
    /// Deliberately not [`std::fmt::Display`] (issue #1593 critic M3): a `Display` impl invites
    /// a caller to reach for `.to_string().is_empty()` as an `Unknown` check, reintroducing the
    /// same stringly-typed comparison this type exists to remove. This method is the one
    /// sanctioned render boundary, used by `format::json`/`format::table` only.
    pub(crate) fn render_text(&self) -> String {
        match self {
            Self::Resolved(version) => version.to_string(),
            Self::Declared(req) => req.as_str().to_string(),
            Self::Unknown => String::new(),
        }
    }
}

/// One completed `update` run's per-dependency plan.
#[derive(Debug, Clone, Default)]
pub struct UpdatePlan {
    /// One entry per candidate dependency this planner considered.
    pub items: Vec<PlannedUpdateItem>,
}

/// A completed `update` run: the plan plus the outcome of the lockfile step that followed it.
#[derive(Debug)]
pub struct UpdateRun {
    /// The per-dependency plan.
    pub plan: UpdatePlan,
    /// What happened to the lockfile after the manifest edit.
    pub lockfile: regen::LockfileOutcome,
}

impl UpdatePlan {
    /// Every item's [`ManifestEdit`], for items whose [`Outcome`] is [`Outcome::Applied`] —
    /// what [`apply_plan`] writes.
    fn applied_edits(&self) -> Vec<ManifestEdit> {
        self.items
            .iter()
            .filter_map(|item| match &item.outcome {
                Outcome::Applied { edit, .. } => Some(edit.clone()),
                _ => None,
            })
            .collect()
    }
}

/// One dependency's disposition in an [`UpdatePlan`].
#[derive(Debug, Clone)]
pub struct PlannedUpdateItem {
    /// The dependency's declared (raw) name.
    pub name: String,
    /// The version this dependency is currently pinned to, its declared requirement text when
    /// no concrete in-use version could be resolved, or [`CurrentVersion::Unknown`] when
    /// neither is available.
    pub current: CurrentVersion,
    /// This item's disposition — the target version considered (even when no edit was
    /// written) lives inside [`Self::outcome`]'s own variant (#1615: folding it into `Outcome`
    /// makes a target only representable where the variant actually carries one, rather than
    /// as a second, independently settable item-level field). Read it via [`Self::target`].
    pub outcome: Outcome,
    /// OSV advisory ids this item resolves. Populated in `--security-only` mode — for
    /// `Unfixable` rows only when a fix is known (`Yanked`, `UnsupportedRequirementShape`,
    /// `OversizedRequirement`, `NoReleaseTagForFix`; empty for `NoVerifiedFix` and
    /// `FetchFailedOrAbsent`, #1618) —
    /// and also in default mode for a cooldown-fallback decision that names a `Flagged`
    /// `latest`/fallback verdict (spec 075 FR-011/FR-012) — empty for an `Unverified` verdict,
    /// which carries no advisory list to report.
    pub advisory_ids: Vec<deps_core::osv::OsvId>,
    /// Whether a matching `[update].ignore` rule exists but was overridden (FR-008,
    /// `--security-only` mode only — the rule never applies in default mode, since a match
    /// there is reported via [`Outcome::Skipped`] with reason [`SkipReason::IgnoreRule`]
    /// instead).
    pub ignore_rule_overridden: bool,
    /// A newer version excluded from this item's [`Self::target`] by an active GOSSIP cooldown
    /// finding (issue #1521 item 1) — mirrors `check`'s identical
    /// [`deps_core::lsp_helpers::PackageVersions::gossip_excluded_version`] attribution
    /// (`crate::report::to_finding`). Populated only for [`Outcome::Applied`] items in default
    /// mode; always `None` under `--security-only`, whose fix target never reads a
    /// GOSSIP-filtered `latest` at all.
    pub gossip_excluded_version: Option<deps_core::ConcreteVersion>,
    /// Spec 075 FR-013: attribution for a cooldown-fallback decision — one field so
    /// [`CooldownFallbackNote::AppliedInsteadOf`] and [`CooldownFallbackNote::Blocked`] can
    /// never both be set for the same item. `None` when no fallback candidate was ever
    /// consulted for this occurrence (`CooldownDisposition::NotEvaluated`/`Cleared`, or
    /// `Blocked { fallback: None }`).
    pub cooldown_fallback: Option<CooldownFallbackNote>,
    /// When the OSV verdict this item reports (a flagged `latest` it refused to write, or the
    /// flagged `latest`/fallback of a cooldown-fallback decision) holds only through sibling
    /// release tags of the version's commit, the tags it matched (#1767). Never set for a
    /// `--security-only` row without a verified fix, which reports no verdict of its own.
    pub osv_sibling_match: Option<deps_core::lsp_helpers::SiblingMatchNote>,
    /// The release-age note of this item: the package manager's own hold that kept `latest`
    /// out (spec 099, on [`SkipReason::WithinNativeCooldown`] items), that the cooldown could not
    /// be checked for a default-mode target of another index, or, under `--security-only`, what
    /// is known about the age of the written fix target.
    pub release_age_note: Option<ReleaseAgeNote>,
    /// The dependency's role in its manifest; `None` when unknown.
    pub dependency_kind: Option<deps_core::DependencyKind>,
    /// Evidence for regenerating and settling a [`Outcome::RequiresLockfileUpdate`] item; written
    /// by the planners (`affected` by the security planner, `cooldown_held` by both) and the
    /// regeneration settlement (`lockfile`), and meaningful only for that outcome.
    pub(crate) lockfile_fix: LockfileFix,
    /// The package path the refused target declares in place of this dependency's name, on a
    /// [`NotEditable::CalledPathMissing`] item.
    pub(crate) declared_path: Option<deps_core::PackageName>,
}

/// What a regeneration may do to a [`Outcome::RequiresLockfileUpdate`] item.
///
/// Meaningful only for [`Outcome::RequiresLockfileUpdate`] items and, for `cooldown_held`
/// and `cooldown_window`, [`Outcome::Applied`] items; every other
/// outcome keeps the default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockfileFix {
    /// The affected ranges of every advisory that applies to the dependency, bound to its OSV
    /// package. Empty when they were not captured or are incomplete, which means no version
    /// other than the fix target itself can ever be cleared.
    pub affected: Vec<deps_core::osv::AffectedRanges>,
    /// The published versions the cooldown held when the plan was made, each with its
    /// [`HoldCause`]. A tool that cannot pin an exact version may lock one of them; a regeneration
    /// that does fails and restores the lock files. Empty when freshness is disabled or nothing
    /// is held; after a cut publish-date lookup with no dates it lists every version.
    pub cooldown_held: Vec<HeldRelease>,
    /// The cooldown window [`Self::cooldown_held`] was judged against; `None` when freshness is
    /// disabled.
    pub cooldown_window: Option<deps_core::CooldownWindow>,
    /// What an `Applied` item becomes when a regeneration resolves it to a held version.
    pub held_edit: HeldEdit,
    /// Where the regenerated lock file left the dependency.
    pub lockfile: LockfileState,
}

/// Why the cooldown holds a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldCause {
    /// The release is inside the cooldown window.
    InsideWindow,
    /// The release's publish time could not be checked, so it may be inside the window. Waiting
    /// does not necessarily clear it.
    PublishTimeUnknown,
}

impl HoldCause {
    /// The relative clause saying why a version is held.
    pub(crate) fn clause(self) -> &'static str {
        match self {
            Self::InsideWindow => "which is inside the freshness cooldown window",
            Self::PublishTimeUnknown => "whose publish time could not be checked",
        }
    }
}

/// A published version the cooldown holds, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldRelease {
    /// The held version.
    pub version: deps_core::ConcreteVersion,
    /// Why it is held.
    pub cause: HoldCause,
}

/// What a regeneration turns an `Applied` item into when the tool resolves it to a held version.
///
/// Held means inside the freshness cooldown window, or with a publish time that could not be
/// checked. Set by the planner that made the item.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HeldEdit {
    /// `--security-only`: [`UnfixableReason::ResolvesWithinCooldown`], which fails the run.
    #[default]
    Unfixable,
    /// Default mode: [`SkipReason::WithinFreshnessCooldown`], the same exit-0 pause the planner
    /// reports for a release it sees held.
    Skip,
}

/// Where a regeneration left a [`Outcome::RequiresLockfileUpdate`] item's lock-file entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LockfileState {
    /// No regeneration touched it.
    #[default]
    Untouched,
    /// The tool moved it to this newer in-range version, which could not be confirmed to lie
    /// outside the advisories' affected ranges.
    MovedTo(deps_core::ConcreteVersion),
    /// The tool resolved it to this newer in-range version, which the cooldown holds, so the
    /// lock file was not moved to it.
    HeldByCooldown(HeldRelease),
}

/// [`ReleaseAgeNote::NoPublishDate`] when the cooldown is on and `target` of `dep`, looked up at
/// an index other than the default registry, has no publish date to check it against.
///
/// The default registries are left out: an ecosystem whose registry dates nothing has no cooldown
/// to report as skipped.
fn undated_release_note(
    dep: &dyn deps_core::Dependency,
    key: &PackageKey,
    analysis: &ManifestAnalysis,
    target: &ConcreteVersion,
    freshness: deps_core::FreshnessSettings,
) -> Option<ReleaseAgeNote> {
    // `--cooldown 0` asks for no check, so there is none to report as skipped.
    freshness.cooldown().filter(|window| window.as_secs() > 0)?;
    if !matches!(
        dep.source(),
        deps_core::parser::DependencySource::AlternateRegistry { .. }
    ) {
        return None;
    }
    let versions = analysis.cached_versions.get(key.normalized())?;
    (versions.published_at_of(target).is_none()
        && versions.missing_publish_time_of(target).is_none())
    .then_some(ReleaseAgeNote::NoPublishDate)
}

/// The published versions of `key` that the cooldown holds at `analysis.now`, by the
/// shared precedence rule (an active GOSSIP finding when the analysis has any, else the local
/// window).
///
/// A version without a known publish time is not held, matching the freshness signal elsewhere,
/// unless its publish-date lookup was cut. Without per-version publish times only `latest` can be
/// dated, so a cut lookup holds every version.
pub(crate) fn cooldown_held_versions(
    analysis: &ManifestAnalysis,
    key: &PackageKey,
    freshness: deps_core::FreshnessSettings,
) -> Vec<HeldRelease> {
    let Some(cooldown) = freshness.cooldown() else {
        return Vec::new();
    };
    let Some(versions) = analysis.cached_versions.get(key.normalized()) else {
        return Vec::new();
    };
    let published: Vec<_> = if versions.publish_times.len() == versions.available.len() {
        versions
            .available
            .iter()
            .zip(versions.publish_times.iter().map(|age| match age {
                deps_core::ReleaseAge::Dated(published_at) => Some(*published_at),
                deps_core::ReleaseAge::Undated | deps_core::ReleaseAge::Missing(_) => None,
            }))
            .collect()
    } else {
        std::iter::once(&versions.latest)
            .chain(versions.available.iter().filter(|v| **v != versions.latest))
            .map(|version| (version, versions.published_at_of(version)))
            .collect()
    };
    published
        .into_iter()
        .filter_map(|(version, published_at)| {
            let cause = match deps_core::lsp_helpers::cooldown_precedence(
                Some(&analysis.gossip_findings),
                key.normalized(),
                version.as_str(),
                published_at,
                versions.missing_publish_time_of(version),
                cooldown,
                analysis.now,
            ) {
                CooldownPrecedence::Cleared => return None,
                CooldownPrecedence::Blocked(CooldownBlocker::PublishTimeUnknown) => {
                    HoldCause::PublishTimeUnknown
                }
                CooldownPrecedence::Blocked(
                    CooldownBlocker::Gossip | CooldownBlocker::Local { .. },
                ) => HoldCause::InsideWindow,
            };
            Some(HeldRelease {
                version: version.clone(),
                cause,
            })
        })
        .collect()
}

/// Why a fix was withheld: the tool resolved a version the cooldown holds.
fn held_reason(held: &HeldRelease, window: Option<deps_core::CooldownWindow>) -> String {
    let HeldRelease { version, cause } = held;
    let clause = cause.clause();
    match cause {
        HoldCause::InsideWindow => {
            let window = window.map_or_else(String::new, |window| {
                format!(" ({})", deps_core::format_duration_bucket(window.as_secs()))
            });
            format!(
                "the tool resolved this dependency to {version}, {clause}{window}, so the fix was \
                 withheld; rerun once that version has cleared the window"
            )
        }
        HoldCause::PublishTimeUnknown => format!(
            "the tool resolved this dependency to {version}, {clause}, so the fix was withheld"
        ),
    }
}

impl LockfileFix {
    /// Records the versions of `key` the cooldown holds and the window they were judged
    /// against.
    pub(crate) fn record_cooldown(
        &mut self,
        analysis: &ManifestAnalysis,
        key: &PackageKey,
        freshness: deps_core::FreshnessSettings,
        held_edit: HeldEdit,
    ) {
        self.cooldown_held = cooldown_held_versions(analysis, key, freshness);
        self.cooldown_window = freshness.cooldown();
        self.held_edit = held_edit;
    }

    /// The reason text of a [`Outcome::RequiresLockfileUpdate`] item, given the generic `base`
    /// reason. Names only the tools of the item's ecosystem that can move a lock file alone, and
    /// no tool when there are none.
    fn reason(&self, base: &str, ecosystem: deps_core::EcosystemId) -> String {
        match &self.lockfile {
            LockfileState::MovedTo(version) => format!(
                "the lock file now resolves {version}, a newer in-range version that could not be \
                 confirmed outside the advisory's affected ranges; review it manually"
            ),
            LockfileState::HeldByCooldown(held) => held_reason(held, self.cooldown_window),
            LockfileState::Untouched => match regen::lockfile_only_tools_text(ecosystem) {
                Some(tools) => {
                    format!("{base} (deps-cli can do it with --lockfile regenerate for {tools})")
                }
                None => base.to_owned(),
            },
        }
    }
}

/// What a plan item says about the release age of the version it concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseAgeNote {
    /// The package manager's own publish-age window covers the version.
    Held {
        /// The configured window that excludes the version.
        cooldown: deps_core::native_cooldown::NativeCooldown,
        /// How long the version stays held.
        hold: deps_core::native_cooldown::NativeHold,
    },
    /// A window applies, but the version's publish time was lost (`--security-only`).
    PublishTimeUnknown,
    /// The cooldown is on, but the index serving the dependency, such as an operator mirror,
    /// reports no publish date, so the version is written unchecked.
    NoPublishDate,
    /// The version is still inside the freshness cooldown (`--security-only`).
    InsideCooldown {
        /// Seconds since publication; `None` when only deps.dev/GOSSIP knows.
        published_age_secs: Option<u64>,
    },
}

/// Why [`PlannedUpdateItem::cooldown_fallback`] is set (spec 075 FR-013) — mirrors
/// [`PlannedUpdateItem::gossip_excluded_version`]'s existing attribution-field shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CooldownFallbackNote {
    /// The fallback candidate was written; names the held `latest` this occurrence targeted
    /// instead, and what holds it.
    AppliedInsteadOf(deps_core::ConcreteVersion, FallbackHold),
    /// A fallback candidate existed but was itself OSV-`Flagged`/`Unverified` (FR-011) and was
    /// never written; names the blocked fallback version.
    Blocked {
        /// The blocked fallback candidate's version.
        version: deps_core::ConcreteVersion,
    },
}

/// What holds the `latest` a fallback candidate stood in for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallbackHold {
    /// The freshness cooldown.
    Freshness,
    /// The package manager's own publish-age window.
    Native(deps_core::native_cooldown::NativeCooldown),
}

/// A dependency's disposition within an [`UpdatePlan`].
///
/// # The invalid state this makes unrepresentable (#1349, #1615)
///
/// Before this type carried [`ManifestEdit`] directly, [`PlannedUpdateItem`] stored `outcome`
/// and `edit: Option<ManifestEdit>` as two independent fields the caller had to keep in sync by
/// convention (#1349) — that combination made `apply_plan` report success (`Ok(())`) without
/// writing anything. `edit` was folded into [`Self::Applied`] to close that gap, but the
/// dependency's target version stayed a second, independently settable field on
/// [`PlannedUpdateItem`] itself, which reopened the same class of bug: an `Applied` item with no
/// target. #1615 folds the target into each variant that actually carries one instead, so
/// [`Self::Applied`] with no target fails to compile:
///
/// ```compile_fail
/// use deps_cli::update::Outcome;
/// use deps_core::edit::ManifestEdit;
/// use deps_core::position::{Position, Range};
///
/// let outcome = Outcome::Applied {
///     edit: ManifestEdit {
///         range: Range::new(Position::new(0, 9), Position::new(0, 14)),
///         new_text: "1.2.0".to_string(),
///     },
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A fix plan existed and its edit was written (or would be, under `--dry-run`).
    /// Contributes to exit 0. Carries the edit and its target version — #1349/#1615: this
    /// makes "applied, but no edit/target to write" unrepresentable, where separate
    /// `PlannedUpdateItem` fields previously let them drift out of sync (`apply_plan` would
    /// report success without writing anything).
    Applied {
        /// The edit [`apply_plan`] writes.
        edit: ManifestEdit,
        /// The version this edit moves the dependency to.
        target: ConcreteVersion,
    },
    /// (`--security-only` with `--lockfile regenerate`) The ecosystem's tool moved the lock file
    /// to the fix target; no edit was planned for the manifest (Go's `go get` may still raise
    /// go.mod's `require`). Contributes to exit 0.
    AppliedViaLockfile {
        /// The version the lock file now holds.
        target: ConcreteVersion,
    },
    /// Excluded from this run, for [`SkipReason`].
    Skipped {
        /// Why this candidate was skipped.
        reason: SkipReason,
        /// The target version considered for this occurrence, when one was known — `None` when
        /// no concrete target exists (an unplannable latest, an ignore-rule skip of an
        /// OSV-blocked fallback, or — under `--security-only` — a not-requested item).
        target: Option<ConcreteVersion>,
    },
    /// (`--security-only` only) The dependency is `Vulnerable`, but its declared requirement
    /// already admits the fix target, so no requirement-level edit exists; the lock file must
    /// move (`--lockfile regenerate`). Contributes to exit 1.
    RequiresLockfileUpdate {
        /// The already-admitted fix target.
        target: ConcreteVersion,
        /// The dependency's ecosystem, which decides the lock-file tools the reason may name.
        ecosystem: deps_core::EcosystemId,
    },
    /// (`--security-only` only) No verified fix could be written, for [`UnfixableReason`].
    /// Contributes to exit 1.
    Unfixable(UnfixableReason),
}

/// Why a candidate with a known newer version must be edited by hand (or not at all).
///
/// Folds the planner's own [`UnplannableReason`] with the report-only reasons shared by
/// `update`'s default mode and `--security-only`, so each is rendered from one place.
///
/// # Examples
///
/// ```
/// use deps_cli::update::{NotEditable, SkipReason};
/// use deps_core::edit::ReportOnlyReason;
///
/// assert_eq!(
///     SkipReason::from_report_only(ReportOnlyReason::HashPinned),
///     SkipReason::NotSafelyEditable(NotEditable::HashPinned)
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEditable {
    /// The planner could not turn the candidate into an edit.
    Unplannable(UnplannableReason),
    /// One of several constraints of one package, so no single rewrite is safe.
    MultipleConstraints,
    /// The file or directory the dependency calls does not exist at the target tag, or the
    /// target version declares another package path than the one required.
    CalledPathMissing,
    /// A hash-pinned requirement.
    HashPinned,
    /// An inline alias.
    InlineAlias,
    /// The version is not written at the reported declaration.
    VersionElsewhere,
    /// The version is set by central package management, in `Directory.Packages.props`.
    CentralVersion,
}

/// Why a default-mode candidate was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// A matching `[update].ignore` rule excluded this dependency (FR-006).
    IgnoreRule,
    /// `--package` was given and this dependency was not named (FR-005).
    NotRequested,
    /// The dependency is outdated but could not be safely rewritten — the registry's cached
    /// `latest` value failed the safety gate, the declared span is not the literal
    /// requirement text (e.g. a Maven `${property}` reference or a Gradle DSL variable/
    /// version-catalog alias), or the formatter has no single unambiguous rewrite for it.
    /// See [`NotEditable`] for which cause applies.
    NotSafelyEditable(NotEditable),
    /// The edit overlapped another item's edit and was dropped by the apply-time dedup pass
    /// (see [`dedup_applied_items`]) — a report never claims `applied` for something that was
    /// not actually written (critic finding M2).
    OverlapsAnotherEdit,
    /// Spec 075 FR-014: nothing available clears the freshness cooldown for this occurrence —
    /// either no fallback candidate exists at all (no lockfile-resolved in-use version to floor
    /// the search, spec 075 OQ1's documented no-floor limitation; or the newest
    /// cooldown-cleared candidate failed an ecosystem-safety/in-use-floor/requirement-floor
    /// guard, FR-001/FR-002/FR-003), or a candidate exists but the fallback view shows it
    /// already satisfies the declared requirement (FR-009, so there is nothing to rewrite), or
    /// it was itself blocked for a non-OSV structural reason (FR-007's decision table). A
    /// fallback candidate blocked by its own OSV verdict is reported separately as
    /// [`Self::NotSafelyEditable`] (exit 1, FR-011) — never demoted to this routine, exit-0
    /// pause. Since the engine (`deps-engine`) now computes a fallback candidate whenever one
    /// exists, this is no longer the unconditional starvation risk it was before spec 075: a
    /// package publishing faster than the cooldown window can still resolve via its fallback,
    /// provided one clears every guard.
    WithinFreshnessCooldown,
    /// The latest version's publish time could not be checked, so it is treated as possibly
    /// inside the freshness cooldown: explained and skipped, never an error (exit 0).
    PublishTimeUnknown,
    /// The package manager's own publish-age window holds back `latest` (spec 099 Phase 1):
    /// explained and skipped, never an error (exit 0).
    WithinNativeCooldown,
    /// `--group <name>` selected a group and this update falls outside it (spec 104 FR-017):
    /// a deliberate exclusion, exit-neutral.
    NotInGroup,
    /// (`--security-only`) The declared version is not the version in use
    /// ([`deps_core::RewriteRestriction::VersionSelector`]: a go.mod `exclude` or `replace`
    /// selects or overrides it), so there is nothing to remediate: skipped, exit-neutral.
    VersionSelector,
    /// (`--security-only`) The vulnerable version pins the target of a go.mod `replace`
    /// ([`deps_core::RewriteRestriction::ReplacementPin`]), which bulk updates never move: the
    /// item carries the fix version for a manual edit, exit-neutral.
    ReplacementPin,
    /// (`--security-only`) The vulnerable version is what a `go.work` `replace` builds
    /// ([`deps_core::RewriteRestriction::WorkspaceReplacement`]): neither a lock file update nor
    /// an edit of the module's own manifest changes it, so the item carries the fix version for
    /// a manual edit of the `replace` directive in `go.work`. The vulnerability stays unfixed, so
    /// it counts as unresolved (exit `1`), unlike [`Self::ReplacementPin`].
    WorkspaceReplacement,
    /// The declaration is a peer requirement
    /// ([`deps_core::RewriteRestriction::PeerRange`]): the host versions a library supports.
    /// Bulk updates report it and never rewrite it, in default and `--security-only` mode alike;
    /// exit-neutral.
    PeerRange,
    /// (`--only`) The update is classified, but its size is outside the selected scope:
    /// a deliberate exclusion, exit-neutral.
    OutsideScope,
    /// (`--only`) The update's size could not be determined: no in-use version resolved for
    /// its requirement, so no scope can vouch for it. Left out, exit-neutral.
    UnclassifiedUpdate,
}

impl SkipReason {
    /// The skip reason of a candidate that is reported but never written.
    #[must_use]
    pub const fn from_report_only(reason: deps_core::edit::ReportOnlyReason) -> Self {
        use deps_core::edit::ReportOnlyReason;
        match reason {
            ReportOnlyReason::PeerRange => Self::PeerRange,
            ReportOnlyReason::MultipleConstraints => {
                Self::NotSafelyEditable(NotEditable::MultipleConstraints)
            }
            ReportOnlyReason::HashPinned => Self::NotSafelyEditable(NotEditable::HashPinned),
            ReportOnlyReason::InlineAlias => Self::NotSafelyEditable(NotEditable::InlineAlias),
            ReportOnlyReason::VersionElsewhere => {
                Self::NotSafelyEditable(NotEditable::VersionElsewhere)
            }
            ReportOnlyReason::CalledPathMissing => {
                Self::NotSafelyEditable(NotEditable::CalledPathMissing)
            }
        }
    }
}

/// Why a `--security-only` candidate could not be fixed.
///
/// The four variants that reject a specific, known fix target (#1614, #1779) carry it inline, so
/// `--security-only` output can report the rejected version instead of nothing; the two that
/// mean no fix target was ever established carry none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnfixableReason {
    /// No independently-verified fix target exists: no advisory has a claimable fix, the fix
    /// target failed the safety gate, or `deps_core::edit`'s internal fix-target verification
    /// could not confirm it — see [`deps_core::edit::VulnFixSkip`] (FR-010).
    NoVerifiedFix,
    /// The dependency's registry fetch failed/timed out, or produced no `PackageVersions`
    /// entry at all — the FR-011 two-signal, load-bearing rule.
    FetchFailedOrAbsent,
    /// The fix target is present in the registry's yanked list with a status that
    /// [`deps_core::RemovalStatus::blocks_resolution`] (FR-012).
    Yanked {
        /// The yanked fix target that was rejected.
        target: ConcreteVersion,
    },
    /// The declared requirement has a shape the formatter has no single unambiguous rewrite
    /// for (e.g. a compound comma-separated Cargo requirement, #1566) *and* a requirement
    /// matcher gave a decisive verdict while the ecosystem does not resolve to the fix: the
    /// requirement excludes the fix target, or admits it but restore resolves below it (a
    /// NuGet bounded range resolves to its lower bound, #2101). Distinct from
    /// [`Outcome::RequiresLockfileUpdate`], which means the requirement already resolves to
    /// the fix and nothing needs rewriting at all. Conflating the two would tell the operator
    /// to regenerate the lock file for a dependency that is still vulnerable (#1566 S1).
    UnsupportedRequirementShape {
        /// The fix target the declared requirement does not resolve to.
        target: ConcreteVersion,
    },
    /// The declared requirement's raw text exceeds `deps_core::lsp_helpers::MAX_REQUIREMENT_LEN`
    /// (`deps_core::lsp_helpers::requirement_is_oversized`, #1472's CWE-400 defense-in-depth
    /// bound) — a size-based fail-closed guard applied *before* a requirement matcher is ever
    /// compiled, never itself a confirmed exclusion. Distinct from
    /// [`Self::UnsupportedRequirementShape`] (#1578 S1): that variant means a matcher actually
    /// ran and confirmed the declared requirement excludes the fix target, while this one means
    /// the matcher never ran at all, so an oversized requirement that would in fact have
    /// admitted the fix is still reported here rather than as
    /// [`Outcome::RequiresLockfileUpdate`] — conflating the two would let a false "confirmed
    /// excluded" claim reach the operator for a case that was never actually checked.
    OversizedRequirement {
        /// The fix target the oversized requirement was never checked against.
        target: ConcreteVersion,
    },
    /// A commit (SHA) pin cannot be rewritten to the fix target because a complete tag list
    /// proves no release tag names that version (#1779). Distinct from
    /// [`Outcome::RequiresLockfileUpdate`]: the declared requirement does not already admit the
    /// fix, so the dependency stays vulnerable until a release tag exists. A missing, cold or
    /// truncated tag list is [`Self::NoVerifiedFix`] instead, since absence is then unproven.
    NoReleaseTagForFix {
        /// The fix target that has no release tag.
        target: ConcreteVersion,
    },
    /// (`--lockfile regenerate`, `--security-only`) Writing the fix edit made the package manager
    /// resolve a newer version the freshness cooldown holds, so the edit was withheld and the
    /// manifest written back without it. Default mode reports the same hold as
    /// [`SkipReason::WithinFreshnessCooldown`] instead.
    ResolvesWithinCooldown {
        /// The fix target whose edit was withheld.
        target: ConcreteVersion,
        /// The held version the package manager resolved, and why it is held.
        resolved: HeldRelease,
    },
}

impl Outcome {
    /// The FR-021 wire token (`--format json`'s `outcome` field, and the table's `[..]`
    /// prefix): one of exactly `applied` / `skipped` / `requires-lockfile-update` /
    /// `unfixable` — a [`SkipReason`]/[`UnfixableReason`]'s own detail is carried in
    /// [`PlannedUpdateItem::reason`] instead, not folded into this token.
    #[must_use]
    pub const fn wire_token(&self) -> &'static str {
        match self {
            Self::Applied { .. } | Self::AppliedViaLockfile { .. } => "applied",
            Self::Skipped { .. } => "skipped",
            Self::RequiresLockfileUpdate { .. } => "requires-lockfile-update",
            Self::Unfixable(_) => "unfixable",
        }
    }

    /// This outcome's target version, when its variant carries one — the sole read path for a
    /// dependency's considered/applied target (#1615), used by [`PlannedUpdateItem::target`] and
    /// every formatter.
    #[must_use]
    pub const fn target(&self) -> Option<&ConcreteVersion> {
        match self {
            Self::Applied { target, .. }
            | Self::AppliedViaLockfile { target }
            | Self::RequiresLockfileUpdate { target, .. } => Some(target),
            Self::Skipped { target, .. } => target.as_ref(),
            Self::Unfixable(
                UnfixableReason::Yanked { target }
                | UnfixableReason::UnsupportedRequirementShape { target }
                | UnfixableReason::OversizedRequirement { target }
                | UnfixableReason::NoReleaseTagForFix { target }
                | UnfixableReason::ResolvesWithinCooldown { target, .. },
            ) => Some(target),
            Self::Unfixable(
                UnfixableReason::NoVerifiedFix | UnfixableReason::FetchFailedOrAbsent,
            ) => None,
        }
    }
}

/// Whether a matching `[update].ignore` rule was overridden by `--security-only` (FR-008).
///
/// # Examples
///
/// ```
/// use deps_cli::update::IgnoreRuleOverride;
///
/// assert!(IgnoreRuleOverride::Overridden.is_overridden());
/// assert!(!IgnoreRuleOverride::NotOverridden.is_overridden());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreRuleOverride {
    /// A rule matched and the run overrode it.
    Overridden,
    /// No rule matched, or the run was not overriding rules.
    NotOverridden,
}

impl IgnoreRuleOverride {
    /// Whether a rule was overridden.
    #[must_use]
    pub const fn is_overridden(self) -> bool {
        match self {
            Self::Overridden => true,
            Self::NotOverridden => false,
        }
    }
}

impl PlannedUpdateItem {
    /// Builds a `PlannedUpdateItem` from its already-computed fields.
    ///
    /// Replaces the near-identical hand-rolled struct literals `security.rs`'s four
    /// terminal-outcome builders and this module's own `resolve_occurrence` `build` closure
    /// previously each constructed independently (issue #1551 finding 5) — a field change
    /// affecting those two call sites now only requires touching this constructor. Fields stay
    /// `pub` and other construction sites remain plain struct literals (e.g. `deps-cli`'s
    /// `exit.rs`, this module's own tests, and the doctest above) — this constructor does not
    /// make the type `#[non_exhaustive]` or migrate every existing literal to it.
    #[must_use]
    pub fn new(
        name: String,
        current: CurrentVersion,
        outcome: Outcome,
        advisory_ids: Vec<deps_core::osv::OsvId>,
        ignore_rule: IgnoreRuleOverride,
        gossip_excluded_version: Option<deps_core::ConcreteVersion>,
        cooldown_fallback: Option<CooldownFallbackNote>,
    ) -> Self {
        Self {
            name,
            current,
            outcome,
            advisory_ids,
            ignore_rule_overridden: ignore_rule.is_overridden(),
            gossip_excluded_version,
            cooldown_fallback,
            osv_sibling_match: None,
            release_age_note: None,
            dependency_kind: None,
            lockfile_fix: LockfileFix::default(),
            declared_path: None,
        }
    }

    /// Attaches the dependency's role ([`Self::dependency_kind`]).
    #[must_use]
    pub const fn with_dependency_kind(
        mut self,
        dependency_kind: Option<deps_core::DependencyKind>,
    ) -> Self {
        self.dependency_kind = dependency_kind;
        self
    }

    /// Attaches the release-age note ([`Self::release_age_note`]).
    #[must_use]
    pub fn with_release_age_note(mut self, release_age_note: Option<ReleaseAgeNote>) -> Self {
        self.release_age_note = release_age_note;
        self
    }

    /// Attaches the sibling-tag attribution of this item's OSV verdict
    /// ([`Self::osv_sibling_match`]).
    #[must_use]
    pub fn with_osv_sibling_match(
        mut self,
        osv_sibling_match: Option<deps_core::lsp_helpers::SiblingMatchNote>,
    ) -> Self {
        self.osv_sibling_match = osv_sibling_match;
        self
    }

    /// This item's considered/applied target version — delegates to [`Outcome::target`], the
    /// sole read path since #1615 folded the target into [`Self::outcome`]'s own variant.
    #[must_use]
    pub const fn target(&self) -> Option<&ConcreteVersion> {
        self.outcome.target()
    }

    /// Whether this item is something the run wanted to fix but could not (exit `1`), as opposed
    /// to applied, or deliberately left alone: the single source for the exit code and for the
    /// pull request body's "could not be updated" count.
    #[must_use]
    pub const fn is_unresolved(&self) -> bool {
        match &self.outcome {
            Outcome::Applied { .. } | Outcome::AppliedViaLockfile { .. } => false,
            Outcome::Skipped { reason, .. } => match reason {
                SkipReason::NotRequested
                | SkipReason::IgnoreRule
                | SkipReason::WithinFreshnessCooldown
                | SkipReason::PublishTimeUnknown
                | SkipReason::WithinNativeCooldown
                | SkipReason::OverlapsAnotherEdit
                | SkipReason::NotInGroup
                | SkipReason::VersionSelector
                | SkipReason::ReplacementPin
                | SkipReason::PeerRange
                | SkipReason::OutsideScope
                | SkipReason::UnclassifiedUpdate => false,
                SkipReason::NotSafelyEditable(_) | SkipReason::WorkspaceReplacement => true,
            },
            Outcome::RequiresLockfileUpdate { .. } | Outcome::Unfixable(_) => true,
        }
    }

    /// The reason text of this item's outcome given the generic `base` reason: the lock-file
    /// evidence replaces `base` where the outcome carries any.
    fn outcome_reason(&self, base: &str) -> String {
        match &self.outcome {
            Outcome::RequiresLockfileUpdate { ecosystem, .. } => {
                self.lockfile_fix.reason(base, *ecosystem)
            }
            Outcome::Unfixable(UnfixableReason::ResolvesWithinCooldown { resolved, .. }) => {
                held_reason(resolved, self.lockfile_fix.cooldown_window)
            }
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            } => match &self.lockfile_fix.lockfile {
                LockfileState::HeldByCooldown(held) => {
                    held_reason(held, self.lockfile_fix.cooldown_window)
                }
                LockfileState::Untouched | LockfileState::MovedTo(_) => base.to_owned(),
            },
            Outcome::Skipped {
                reason: SkipReason::WorkspaceReplacement,
                ..
            } => {
                let replaced = self.current.render_text();
                format!(
                    "the version in use ({replaced}) is pinned by a `replace` directive in go.work: change that directive. A lock file update or an edit of go.mod does not move it"
                )
            }
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(NotEditable::CalledPathMissing),
                ..
            } => self.declared_path.as_ref().map_or_else(
                || base.to_owned(),
                |declared| {
                    let declared = declared.as_str();
                    format!(
                        "the target version declares its module path as {declared}, not {name}: require {declared} instead",
                        name = self.name
                    )
                },
            ),
            _ => base.to_owned(),
        }
    }

    /// The base reason text of a [`SkipReason::NotSafelyEditable`] skip.
    fn not_safely_editable_reason(&self, why: NotEditable) -> &'static str {
        // `NotSafelyEditable(LatestFlaggedByOsv|LatestUnverified)` is reused for a blocked
        // fallback candidate (row 10, FR-011) as well as a blocked `latest`, and
        // `UpdateCandidate` carries no marker of the view, so `cooldown_fallback` names it.
        let fallback_blocked = matches!(
            self.cooldown_fallback,
            Some(CooldownFallbackNote::Blocked { .. })
        );
        match why {
            NotEditable::Unplannable(UnplannableReason::UnsafeLatestVersion) => {
                "the registry-reported latest version failed a safety check"
            }
            NotEditable::Unplannable(UnplannableReason::NonLiteralSpan) => {
                "the declared version is not a plain literal (e.g. a property reference or variable) and cannot be safely rewritten"
            }
            NotEditable::Unplannable(UnplannableReason::EntityEncodedLiteral) => {
                "the declared version is written with XML character references and cannot be safely rewritten: edit it by hand"
            }
            NotEditable::Unplannable(UnplannableReason::AliasedSpecifier) => {
                "the declared version is part of an alias specifier and cannot be safely rewritten: edit it by hand"
            }
            NotEditable::Unplannable(UnplannableReason::SplitAcrossLines) => {
                "the requirement spans several lines and is not rewritten: edit it by hand"
            }
            NotEditable::Unplannable(UnplannableReason::NoOpRewrite) => {
                "no single unambiguous rewrite exists for this dependency's requirement syntax"
            }
            NotEditable::Unplannable(UnplannableReason::UnrecognisedRequirement) => {
                "the declared requirement is in a syntax that is not recognised and is not rewritten: edit it by hand"
            }
            NotEditable::CalledPathMissing => {
                "the called file or path does not exist at the target tag"
            }
            NotEditable::VersionElsewhere => {
                "the version is not written in this declaration (it is shared by a list of packages, declared in an imported file, or known from the lock file only): edit it where it is declared"
            }
            NotEditable::CentralVersion => {
                "the version is set centrally: edit the `PackageVersion` entry in Directory.Packages.props"
            }
            NotEditable::InlineAlias => {
                "the requirement is an inline alias (`A as B`) and is not rewritten: edit it by hand"
            }
            NotEditable::HashPinned => {
                "the requirement is pinned with --hash and the hashes would have to be regenerated: update it by hand or with the tool that generated the file"
            }
            NotEditable::MultipleConstraints => {
                "one of several version constraints of this package; rewriting it would collapse them"
            }
            NotEditable::Unplannable(UnplannableReason::LatestFlaggedByOsv) if fallback_blocked => {
                "the cooldown fallback candidate is flagged by OSV.dev — refusing to write it"
            }
            NotEditable::Unplannable(UnplannableReason::LatestFlaggedByOsv) => {
                "the registry's latest version is flagged by OSV.dev — refusing to write it"
            }
            NotEditable::Unplannable(UnplannableReason::LatestUnverified) if fallback_blocked => {
                "the cooldown fallback candidate could not be verified against OSV.dev — refusing to write it"
            }
            NotEditable::Unplannable(UnplannableReason::LatestUnverified) => {
                "the registry's latest version could not be verified against OSV.dev — refusing to write it"
            }
        }
    }

    /// A one-line human-readable reason for [`Self::outcome`] (FR-021's `reason` field).
    #[must_use]
    pub fn reason(&self) -> String {
        let base = match &self.outcome {
            Outcome::Applied { .. } => "update applied",
            Outcome::AppliedViaLockfile { .. } => {
                "fix applied through the lock file; the declared requirement already admits it"
            }
            Outcome::Skipped {
                reason: SkipReason::IgnoreRule,
                ..
            } => "matched an [update].ignore rule",
            Outcome::Skipped {
                reason: SkipReason::NotRequested,
                ..
            } => "not named by --package",
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(why),
                ..
            } => self.not_safely_editable_reason(*why),
            Outcome::Skipped {
                reason: SkipReason::OverlapsAnotherEdit,
                ..
            } => "this edit's span overlapped another item's and was dropped",
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            } => "the selected update target was published within the freshness cooldown window",
            Outcome::Skipped {
                reason: SkipReason::PublishTimeUnknown,
                ..
            } => {
                "the latest version's publish time could not be checked, so it may be within the freshness cooldown window"
            }
            Outcome::Skipped {
                reason: SkipReason::WithinNativeCooldown,
                ..
            } => "the latest version is held back by the package manager's own publish-age window",
            Outcome::Skipped {
                reason: SkipReason::NotInGroup,
                ..
            } => "outside the selected --group",
            Outcome::Skipped {
                reason: SkipReason::VersionSelector,
                ..
            } => "not the version in use: a go.mod exclude or replace selects or overrides it",
            Outcome::Skipped {
                reason: SkipReason::ReplacementPin,
                ..
            } => {
                "pins the module of a go.mod replace directive; bulk updates never move it: edit the replace line"
            }
            Outcome::Skipped {
                reason: SkipReason::OutsideScope,
                ..
            } => "outside the version scope selected with --only",
            Outcome::Skipped {
                reason: SkipReason::UnclassifiedUpdate,
                ..
            } => {
                "left out by --only: the update type could not be determined (no in-use version resolved for this requirement)"
            }
            Outcome::Skipped {
                reason: SkipReason::WorkspaceReplacement,
                ..
            } => "pinned by a replace directive in go.work",
            Outcome::Skipped {
                reason: SkipReason::PeerRange,
                ..
            } => {
                "a peer requirement lists the host versions the package supports; bulk updates leave it alone: edit it by hand (or use the editor's per-line action)"
            }
            Outcome::RequiresLockfileUpdate { .. } => {
                "declared requirement already admits the fix target, but the lock file still resolves a vulnerable version; update the lock file"
            }
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix) => {
                "no independently-verified fix target is available"
            }
            Outcome::Unfixable(UnfixableReason::FetchFailedOrAbsent) => {
                "registry fetch for this dependency failed or returned no data"
            }
            Outcome::Unfixable(UnfixableReason::Yanked { .. }) => "the fix target is yanked",
            Outcome::Unfixable(UnfixableReason::UnsupportedRequirementShape { .. }) => {
                "the declared requirement's syntax has no safe single-value rewrite and does not already resolve to the fix target — manual edit required"
            }
            Outcome::Unfixable(UnfixableReason::OversizedRequirement { .. }) => {
                "the declared requirement is too large to safely evaluate; treating as unfixable — manual edit required"
            }
            Outcome::Unfixable(UnfixableReason::NoReleaseTagForFix { .. }) => {
                "the fix version has no matching release in the repository's complete tag/release list, so the commit pin cannot be rewritten — wait for a release or edit manually"
            }
            Outcome::Unfixable(UnfixableReason::ResolvesWithinCooldown { .. }) => {
                "the fix edit was withheld: the package manager would resolve a version the freshness cooldown holds"
            }
        };
        let mut reason = self.outcome_reason(base);
        if self.ignore_rule_overridden {
            reason.push_str(" (a matching [update].ignore rule was overridden by --security-only)");
        }
        // Issue #1521 item 1: mirrors `crate::report::to_finding`'s identical GOSSIP-cooldown
        // message attribution for `check`.
        if self.gossip_excluded_version.is_some() {
            reason.push_str(
                " (a newer version was excluded from this pick by an active GOSSIP cooldown finding)",
            );
        }
        // Spec 075 FR-013: attributes a cooldown-fallback decision on top of the base reason —
        // `AppliedInsteadOf` names the fresher version this item bypassed; `Blocked` names the
        // specific candidate the base text above already describes as blocked (see the
        // `NotSafelyEditable` match arms' own fallback-aware wording).
        match &self.cooldown_fallback {
            Some(CooldownFallbackNote::AppliedInsteadOf(latest, hold)) => {
                let held = match hold {
                    FallbackHold::Freshness => {
                        "is still within its freshness cooldown window".to_string()
                    }
                    FallbackHold::Native(cooldown) => format!("is excluded by {cooldown}"),
                };
                reason.push_str(&format!(
                    " (targeted a cooldown-cleared fallback instead of {latest}, which {held})"
                ));
            }
            Some(CooldownFallbackNote::Blocked { version }) => {
                reason.push_str(&format!(" (candidate: {version})"));
            }
            None => {}
        }
        if let Some(note) = &self.osv_sibling_match {
            reason.push_str(&format!(" ({note})"));
        }
        match &self.release_age_note {
            Some(ReleaseAgeNote::Held { cooldown, hold }) => match &self.outcome {
                Outcome::Applied { .. } | Outcome::AppliedViaLockfile { .. } => {
                    reason.push_str(&format!(" (inside {cooldown})"));
                }
                _ => reason.push_str(&format!(
                    " (excluded by {cooldown}; {})",
                    hold.eligibility_clause()
                )),
            },
            Some(ReleaseAgeNote::PublishTimeUnknown) => {
                reason.push_str(" (publish time could not be checked)");
            }
            Some(ReleaseAgeNote::NoPublishDate) => reason.push_str(
                " (release cooldown not checked: the package index reports no publish date)",
            ),
            Some(ReleaseAgeNote::InsideCooldown {
                published_age_secs: Some(age),
            }) => reason.push_str(&format!(
                " (inside the release cooldown, published {})",
                deps_core::format_relative_age(*age)
            )),
            Some(ReleaseAgeNote::InsideCooldown {
                published_age_secs: None,
            }) => reason.push_str(" (inside the release cooldown (deps.dev/GOSSIP))"),
            None => {}
        }
        reason
    }
}

/// `--package` narrowing input, matched after `formatter.normalize_package_name` on both
/// sides (FR-005).
#[must_use]
pub fn is_requested(
    package_filter: &[String],
    normalized_name: &NormalizedName,
    formatter: &dyn EcosystemFormatter,
) -> bool {
    package_filter.is_empty()
        || package_filter.iter().any(|name| {
            formatter.normalize_package_name(&PackageName::new(name.clone())) == *normalized_name
        })
}

/// Spec 075 FR-007/FR-008/FR-010: the fallback-substituted view [`plan_updates`] feeds through
/// [`deps_core::ParsedManifest::collect_update_candidates`] alongside the real `latest` view — only `latest` swapped for
/// each dependency's stored cooldown-fallback candidate, when one exists.
///
/// Reuses [`ManifestAnalysis::cooldown_fallback_view`] when `analyze_manifest` already built it
/// for its own FR-010 OSV round, rather than recomputing an identical view from scratch (issue
/// #1551 finding 3) — that field already carries the same "something actually changed" gate
/// `analyze_manifest`'s own OSV round applies (NFR-004: zero extra work when nothing is
/// cooldown-blocked with a usable fallback). When the field was never populated (a caller that
/// built [`ManifestAnalysis`] directly, e.g. this module's own tests), the identical gate is
/// applied here instead of computing the view unconditionally — `None` either way means
/// `plan_updates` skips [`deps_core::ParsedManifest::collect_update_candidates`]'s full-manifest pass over the fallback
/// view entirely, since `resolve_occurrence` only ever consults it when a dependency's own
/// [`cooldown_disposition`] names an eligible version.
///
/// The reuse path (impl-critic m3) does *not* re-apply `freshness`/`now` to the already-built
/// view — it relies on the caller passing the same values `analyze_manifest` used to build it,
/// the same invariant [`ManifestAnalysis::now`]'s own doc already requires of every
/// `plan_updates` caller. A caller that violates it only affects this reuse path, never the
/// recompute-and-gate fallback below, which always uses its own `freshness`/`now` arguments.
fn resolve_cooldown_fallback_view(
    analysis: &ManifestAnalysis,
    freshness: deps_core::FreshnessSettings,
    now: deps_core::PublishTime,
) -> Option<FallbackView> {
    if let Some(view) = analysis.cooldown_fallback_view.as_ref() {
        return Some(view.clone());
    }
    let view = deps_core::lsp_helpers::cooldown_fallback_view(
        &analysis.cached_versions,
        &analysis.resolved_versions,
        &analysis.resolved_version_candidates,
        analysis.parse_result.as_ref(),
        Some(&analysis.gossip_findings),
        freshness,
        now,
    );
    view.is_substituted().then_some(view)
}

/// Default-mode planner: every dependency [`deps_core::edit::collect_update_candidates`]
/// considers, narrowed by `--package` and `[update].ignore` (FR-003, FR-005, FR-006, FR-007).
///
/// An outdated dependency `collect_update_candidates` could not safely rewrite (a
/// [`deps_core::edit::UpdateCandidate::Unplannable`] — an unsafe registry value, a
/// non-literal span, or a formatter with no unambiguous rewrite) is still reported here as
/// [`Outcome::Skipped`] with reason [`SkipReason::NotSafelyEditable`] rather than silently
/// vanishing from the plan (spec 068 S4) — a `--package <NAME>` run naming exactly that
/// dependency must not exit 0 with no signal.
///
/// `[update].ignore` rules are honored only when `ignore_rules` was actually built from an
/// explicit `--config <path>` (FR-007) — callers pass [`IgnoreRules::empty`] otherwise, never
/// an auto-discovered config's rules.
///
/// `formatter` must be the document's own formatter (the one of the ecosystem that parsed it).
///
/// # Examples
///
/// ```
/// # use std::assert_matches;
/// use deps_cli::analyze::ManifestAnalysis;
/// use deps_cli::update::ignore::IgnoreRules;
/// use deps_cli::update::{Outcome, plan_updates};
/// use deps_core::lsp_helpers::{DependencyOutcomes, PackageVersions};
/// use deps_core::parser::DependencySource;
/// use deps_core::position::{Position, Range};
/// use deps_core::test_util::{StubFormatter, stub_document_with};
/// use deps_core::{
///     ConcreteVersion, Dependency, EcosystemId, PackageName, ParseResult, TypedParseResult,
///     VersionReq,
/// };
/// use std::collections::{HashMap, HashSet};
///
/// struct MockDep { name: PackageName, version_req: VersionReq, version_range: Range }
/// # deps_core::impl_unprobed_dependency!(MockDep);
/// impl Dependency for MockDep {
///     fn name(&self) -> &PackageName { &self.name }
///     fn name_range(&self) -> Range { Range::default() }
///     fn version_requirement(&self) -> Option<&VersionReq> { Some(&self.version_req) }
///     fn version_range(&self) -> Option<Range> { Some(self.version_range) }
///     fn source(&self) -> DependencySource { DependencySource::Registry }
/// }
///
/// struct MockParseResult { deps: Vec<MockDep>, uri: url::Url }
/// impl ParseResult for MockParseResult {
///     fn dependencies(&self) -> Vec<&dyn Dependency> {
///         self.deps.iter().map(|d| d as &dyn Dependency).collect()
///     }
///     fn workspace_root(&self) -> Option<&std::path::Path> { None }
///     fn uri(&self) -> &url::Url { &self.uri }
/// }
/// impl TypedParseResult for MockParseResult {
///     type Dep = MockDep;
///     fn own_dependencies(&self) -> &[MockDep] { &self.deps }
/// }
///
/// let content = r#"serde = "1.0.0""#;
/// let mut cached_versions = HashMap::new();
/// cached_versions.insert(deps_core::NormalizedName::for_test("serde"), PackageVersions::latest_only("1.2.0"));
///
/// let analysis = ManifestAnalysis {
///     parse_result: stub_document_with(
///         MockParseResult {
///             deps: vec![MockDep {
///                 name: PackageName::new("serde"),
///                 version_req: VersionReq::new("1.0.0"),
///                 version_range: Range::new(Position::new(0, 9), Position::new(0, 14)),
///             }],
///             uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
///         },
///         StubFormatter::DEFAULT.for_dependency::<MockDep>(),
///         EcosystemId::Cargo,
///     ),
///     uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
///     now: deps_core::PublishTime::now(),
///     ecosystem_id: EcosystemId::Cargo,
///     cached_versions,
///     resolved_versions: HashMap::new(),
///     resolved_version_candidates: HashMap::new(),
///     outcomes: DependencyOutcomes::new(),
///     vulnerabilities: None,
///     latest_status: None,
///     fallback_status: None,
///     cooldown_fallback_view: None,
///     gossip_findings: HashMap::new(),
///     licenses: HashMap::new(),
///     license_policy: deps_core::licenses::LicensePolicy::default(),
///     license_source: deps_core::LicenseSource::default(),
///     network: deps_core::NetworkMode::Online,
///     fetch_failed: HashSet::new(),
///     registry_unreachable: false,
///     license_fetch_incomplete: false,
///     probe_report: deps_core::lsp_helpers::ProbeReport::default(),
/// };
///
/// // Freshness is disabled by default, so this fixture never reaches the fallback-edit guard
/// // — the closure is never actually called.
/// let reparse = |_content: &str| -> Option<Box<dyn ParseResult>> { None };
///
/// let plan = plan_updates(
///     &analysis,
///     content,
///     &reparse,
///     &[],
///     &IgnoreRules::empty(),
///     deps_core::FreshnessSettings::default(),
///     deps_core::PublishTime::now(),
/// );
///
/// assert_eq!(plan.items.len(), 1);
/// assert_matches!(plan.items[0].outcome, Outcome::Applied { .. });
/// assert_eq!(plan.items[0].target(), Some(&ConcreteVersion::from("1.2.0")));
/// ```
#[must_use]
pub fn plan_updates(
    analysis: &ManifestAnalysis,
    content: &str,
    reparse: &dyn ManifestReparse,
    package_filter: &[String],
    ignore_rules: &IgnoreRules,
    freshness: deps_core::FreshnessSettings,
    now: deps_core::PublishTime,
) -> UpdatePlan {
    let mut planner = UpdatePlanner::new(
        analysis,
        content,
        package_filter,
        ignore_rules,
        freshness,
        now,
    );
    planner.verify_fallbacks(reparse, content);
    let mut items = planner.resolve_items();

    // FR-015: the overlap-collapsing pass runs AFTER per-occurrence view selection, over the
    // chosen `PlannedUpdate`s only — never over both views' raw candidates. This also makes
    // `SkipReason::OverlapsAnotherEdit` reachable from this planner for the first time (it
    // previously only ever came from `security::plan_security_updates`'s own items, since this
    // planner's pre-#1543 pre-classification dedup dropped an overlapping candidate silently,
    // with no `PlannedUpdateItem` at all).
    dedup_applied_items(&mut items);

    UpdatePlan { items }
}

/// Base identity every dependency carries unconditionally — `(normalized_name, name_range)` —
/// grouped (not collapsed) so a genuine collision (two dependencies sharing both, e.g.
/// Gradle/Composer's degraded-position parsing) stays visible instead of one silently
/// shadowing the other. [`Self::key`] resolves each occurrence's `version_range` via
/// `Dependency::version_range()` uniformly, rather than from whichever `UpdateCandidate`
/// variant a given view happened to produce — but only when the group has exactly one member:
/// code review traced a path where the earlier single-dep-per-pair map let a collision's
/// downgrade guard (`fallback_satisfies_requirement`) silently run against the WRONG
/// occurrence's declared requirement. `None` on a detected collision is deliberate — every
/// lookup keyed on it (the downgrade guard, OSV advisory attribution) then fails closed
/// instead of guessing.
struct OccurrenceIndex<'a> {
    formatter: &'a dyn EcosystemFormatter,
    deps: HashMap<(NormalizedName, deps_core::position::Range), Vec<&'a dyn deps_core::Dependency>>,
}

impl<'a> OccurrenceIndex<'a> {
    fn new(analysis: &'a ManifestAnalysis) -> Self {
        let formatter = analysis.parse_result.formatter();
        let mut deps: HashMap<_, Vec<&'a dyn deps_core::Dependency>> = HashMap::new();
        for dep in analysis.parse_result.dependencies() {
            deps.entry((
                formatter.normalize_package_name(dep.name()),
                dep.name_range(),
            ))
            .or_default()
            .push(dep);
        }
        Self { formatter, deps }
    }

    fn key(
        &self,
        normalized_name: &NormalizedName,
        name_range: deps_core::position::Range,
    ) -> OccurrenceKey {
        let version_range = match self
            .deps
            .get(&(normalized_name.clone(), name_range))
            .map(Vec::as_slice)
        {
            Some([dep]) => dep.version_range(),
            _ => None,
        };
        (normalized_name.clone(), name_range, version_range)
    }

    fn is_unique(
        &self,
        normalized_name: NormalizedName,
        name_range: deps_core::position::Range,
    ) -> bool {
        self.deps
            .get(&(normalized_name, name_range))
            .is_some_and(|deps| deps.len() == 1)
    }

    /// One dependency of the colliding group `key` names, for what every member shares (its
    /// release-age window).
    fn group_dep(&self, key: &OccurrenceKey) -> Option<&'a dyn deps_core::Dependency> {
        self.deps
            .get(&(key.0.clone(), key.1))
            .and_then(|group| group.first().copied())
    }

    fn unambiguous_key(&self, dep: &dyn deps_core::Dependency) -> Option<OccurrenceKey> {
        let normalized_name = self.formatter.normalize_package_name(dep.name());
        let name_range = dep.name_range();
        self.is_unique(normalized_name.clone(), name_range)
            .then(|| self.key(&normalized_name, name_range))
    }
}

/// The planner behind [`plan_updates`]: owns the lookup maps shared by its passes (fallback
/// verification, per-occurrence resolution).
struct UpdatePlanner<'a> {
    analysis: &'a ManifestAnalysis,
    package_filter: &'a [String],
    ignore_rules: &'a IgnoreRules,
    freshness: deps_core::FreshnessSettings,
    now: deps_core::PublishTime,
    vuln_keys: deps_core::osv::VulnKeys,
    index: OccurrenceIndex<'a>,
    fallback_by_key: HashMap<OccurrenceKey, UpdateCandidate>,
    occurrences: Vec<Occurrence>,
    pending: HashMap<OccurrenceKey, Vec<usize>>,
    guarded: HashMap<OccurrenceKey, PlannedUpdate>,
}

impl<'a> UpdatePlanner<'a> {
    fn new(
        analysis: &'a ManifestAnalysis,
        content: &str,
        package_filter: &'a [String],
        ignore_rules: &'a IgnoreRules,
        freshness: deps_core::FreshnessSettings,
        now: deps_core::PublishTime,
    ) -> Self {
        let latest_candidates = analysis.parse_result.collect_update_candidates(
            content,
            analysis.version_data(),
            freshness,
        );

        // Spec 075 FR-007/FR-008: a fallback view of the registry data (only `latest` swapped
        // for each dependency's stored cooldown-fallback candidate, when one exists) fed
        // through the exact same planner — so a fallback candidate is verified/planned
        // identically to `latest`, never through a separate code path. Only occurrences already
        // present in `latest_candidates` (i.e. `Outdated` against real `latest`) ever look this
        // up (FR-008). `resolve_cooldown_fallback_view` reuses `analysis.cooldown_fallback_view`
        // when `analyze_manifest` already built it (issue #1551 finding 3), and gates the
        // `collect_update_candidates` pass below on the same "something actually changed" check
        // either way — `None` means no dependency is cooldown-blocked with a usable fallback.
        let fallback_view = resolve_cooldown_fallback_view(analysis, freshness, now);
        let fallback_candidates = match fallback_view.as_ref() {
            Some(view) => analysis.parse_result.collect_update_candidates(
                content,
                view.read(analysis.version_data()),
                freshness,
            ),
            None => Vec::new(),
        };

        let index = OccurrenceIndex::new(analysis);

        // Same collision guard as `OccurrenceIndex::unambiguous_key`: a colliding occurrence's
        // fallback candidate is excluded rather than collapsed with the other's, so both
        // occurrences fall through to the same "fallback absent" (row 6) handling instead of
        // one silently stealing the other's `SkipReason`/attribution in the `Unplannable`
        // branch (impl-critic, rows 8/10/11).
        let fallback_by_key: HashMap<OccurrenceKey, UpdateCandidate> = fallback_candidates
            .into_iter()
            .filter(|c| {
                let (normalized_name, name_range) = candidate_identity(c);
                index.is_unique(normalized_name, name_range)
            })
            .map(|c| {
                let (normalized_name, name_range) = candidate_identity(&c);
                (index.key(&normalized_name, name_range), c)
            })
            .collect();

        let vuln_keys = analysis.parse_result.vulnerability_keys(
            &analysis.resolved_versions,
            Some(&analysis.resolved_version_candidates),
        );

        // `FormattedDependency` is valid only inside the visitor callback, so every occurrence
        // whose dependency is unambiguous is resolved there; the rest (collisions) resolve
        // without one.
        let occurrences: Vec<Occurrence> = latest_candidates
            .into_iter()
            .map(|candidate| {
                let (normalized_name, name_range) = candidate_identity(&candidate);
                Occurrence {
                    key: index.key(&normalized_name, name_range),
                    candidate: Some(candidate),
                    item: None,
                }
            })
            .collect();
        let mut pending: HashMap<OccurrenceKey, Vec<usize>> = HashMap::new();
        for (position, occurrence) in occurrences.iter().enumerate() {
            pending
                .entry(occurrence.key.clone())
                .or_default()
                .push(position);
        }

        Self {
            analysis,
            package_filter,
            ignore_rules,
            freshness,
            now,
            vuln_keys,
            index,
            fallback_by_key,
            occurrences,
            pending,
            guarded: HashMap::new(),
        }
    }

    /// Pass 1 (#2231): every occurrence that reaches the fallback guard is verified in one
    /// batch, so `reparse` runs a constant number of times however many dependencies are held.
    fn verify_fallbacks(&mut self, reparse: &dyn ManifestReparse, content: &str) {
        let mut guard_requests = Vec::new();
        let mut guard_keys = Vec::new();
        self.analysis
            .parse_result
            .for_each_formatted_dependency(&mut |bound| {
                let Some(key) = self.index.unambiguous_key(bound.dependency()) else {
                    return;
                };
                let Some(candidate) = self
                    .pending
                    .get(&key)
                    .and_then(|indices| indices.first())
                    .and_then(|&position| self.occurrences.get(position))
                    .and_then(|occurrence| occurrence.candidate.as_ref())
                else {
                    return;
                };
                if let Some(request) = fallback_guard_request(
                    candidate,
                    self.fallback_by_key.get(&key),
                    bound,
                    self.analysis,
                    self.package_filter,
                    self.freshness,
                    self.now,
                ) {
                    guard_requests.push(request);
                    guard_keys.push(key);
                }
            });
        self.guarded = guard_keys
            .into_iter()
            .zip(held_fallback_updates(
                self.index.formatter,
                &guard_requests,
                reparse,
                content,
            ))
            .filter_map(|(key, update)| Some((key, update?)))
            .collect();
    }

    /// Pass 2: each occurrence resolves against its guarded substitute; collisions resolve
    /// afterwards without a bound dependency.
    fn resolve_items(&mut self) -> Vec<PlannedUpdateItem> {
        let analysis = self.analysis;
        let mut occurrences = std::mem::take(&mut self.occurrences);
        let mut pending = std::mem::take(&mut self.pending);
        analysis
            .parse_result
            .for_each_formatted_dependency(&mut |bound| {
                let Some(key) = self.index.unambiguous_key(bound.dependency()) else {
                    return;
                };
                for position in pending.remove(&key).unwrap_or_default() {
                    let Some(occurrence) = occurrences.get_mut(position) else {
                        continue;
                    };
                    if let Some(candidate) = occurrence.candidate.take() {
                        occurrence.item = Some(self.resolve(candidate, key.clone(), Some(bound)));
                    }
                }
            });
        occurrences
            .into_iter()
            .filter_map(|occurrence| {
                occurrence.item.or_else(|| {
                    occurrence
                        .candidate
                        .map(|candidate| self.resolve(candidate, occurrence.key, None))
                })
            })
            .collect()
    }

    fn resolve(
        &mut self,
        candidate: UpdateCandidate,
        key: OccurrenceKey,
        dep: Option<&dyn FormattedDependency<'_>>,
    ) -> PlannedUpdateItem {
        let item = self.resolve_occurrence(candidate, key, dep);
        with_cooldown_held(item, dep, self.analysis, self.freshness)
    }
}

/// One latest-view candidate on its way to a [`PlannedUpdateItem`]: resolved inside the
/// dependency visitor when its dependency is unambiguous, afterwards (without one) otherwise.
struct Occurrence {
    key: OccurrenceKey,
    candidate: Option<UpdateCandidate>,
    item: Option<PlannedUpdateItem>,
}

/// Spec 075 FR-007: one manifest occurrence's join key between the latest and fallback views —
/// `(normalized_name, name_range, version_range)` rather than `name_range` alone (fix-cycle
/// item 6/M2 minor, strengthened per code review): some formatters' degraded parsing paths
/// (Gradle's `find_name_range`, Composer's AST-degraded path) can return `Range::default()` for
/// more than one occurrence in the same manifest — a bare `name_range` collision would hand one
/// occurrence another package's fallback edit, and for two occurrences of the *same* package
/// name, that could approve a downgrade against the WRONG occurrence's declared requirement
/// (FR-003's guard would run with a `&dyn Dependency` borrowed from a different span).
///
/// `version_range` is always resolved from [`deps_core::Dependency::version_range`] itself (via
/// [`plan_updates`]'s `occurrence_key` closure), never from a specific [`UpdateCandidate`]
/// variant's own field — an occurrence that is `Planned` in one view and `Unplannable` in the
/// other (rows 7/10, this feature's own main additions) must still resolve to the identical key
/// in both, or the cross-view join breaks. This discriminates two occurrences of the same
/// package whenever their version text sits at different positions — true in every realistic
/// case, since that is where the difference between two declarations actually lives even when
/// both degrade to the same synthetic name range. The residual gap this cannot close is two
/// occurrences of one package whose version text ALSO sits at the same (degraded) position;
/// closing that fully needs the deeper per-occurrence identity plan.md's `OccurrenceCandidate`
/// design implies.
type OccurrenceKey = (
    NormalizedName,
    deps_core::position::Range,
    Option<deps_core::position::Range>,
);

/// [`UpdateCandidate`]'s `(normalized_name, name_range)` — the two fields every variant carries
/// unconditionally, fed into [`plan_updates`]'s `occurrence_key` closure to resolve the full
/// [`OccurrenceKey`] (including `version_range`) uniformly regardless of Planned/Unplannable.
fn candidate_identity(candidate: &UpdateCandidate) -> (NormalizedName, deps_core::position::Range) {
    match candidate {
        UpdateCandidate::Planned(p) => (p.key.normalized().clone(), p.name_range),
        UpdateCandidate::Held {
            key, name_range, ..
        }
        | UpdateCandidate::ReportOnly {
            key, name_range, ..
        }
        | UpdateCandidate::Unplannable {
            key, name_range, ..
        } => (key.normalized().clone(), *name_range),
    }
}

/// The package a candidate belongs to.
const fn candidate_key(candidate: &UpdateCandidate) -> &PackageKey {
    match candidate {
        UpdateCandidate::Planned(p) => &p.key,
        UpdateCandidate::Held { key, .. }
        | UpdateCandidate::ReportOnly { key, .. }
        | UpdateCandidate::Unplannable { key, .. } => key,
    }
}

/// What the release-age windows say about one occurrence's `latest`.
struct OccurrenceCooldown<'a> {
    package_versions: Option<&'a deps_core::lsp_helpers::PackageVersions>,
    native_gate: Option<deps_core::native_cooldown::NativeGate<'a>>,
    disposition: CooldownDisposition<'a>,
}

/// The registry entry of `key` as the declaration `dep` reads it: its own build's "latest".
fn declared_entry<'a>(
    dep: Option<&dyn deps_core::Dependency>,
    key: &PackageKey,
    analysis: &'a ManifestAnalysis,
) -> Option<Cow<'a, deps_core::lsp_helpers::PackageVersions>> {
    let declared = dep.and_then(deps_core::Dependency::version_requirement);
    let formatter = analysis.parse_result.formatter();
    analysis
        .cached_versions
        .get(key.normalized())
        .map(|versions| versions.for_declaration(declared, formatter))
}

/// The one place an occurrence's [`CooldownDisposition`] is computed, shared by the guard
/// batching pass and `resolve_occurrence` so they cannot disagree on which occurrences
/// reach the fallback guard.
fn occurrence_cooldown<'a>(
    dep: Option<&'a dyn deps_core::Dependency>,
    package_versions: Option<&'a deps_core::lsp_helpers::PackageVersions>,
    package_key: &PackageKey,
    analysis: &'a ManifestAnalysis,
    freshness: deps_core::FreshnessSettings,
    now: deps_core::PublishTime,
) -> OccurrenceCooldown<'a> {
    let version_data = analysis.version_data();
    let native_gate = dep.and_then(|dep| {
        deps_core::native_cooldown::NativeGate::for_dependency(dep, package_key, &version_data)
    });
    let disposition = package_versions.map_or(CooldownDisposition::NotEvaluated, |versions| {
        cooldown_disposition(
            versions,
            package_key.normalized(),
            freshness,
            Some(&analysis.gossip_findings),
            native_gate.as_ref(),
            now,
        )
    });
    OccurrenceCooldown {
        package_versions,
        native_gate,
        disposition,
    }
}

/// What the planner does with an occurrence before any release-age window is consulted.
///
/// The one place that decides which occurrences may reach the fallback guard, shared by the
/// guard batching pass and [`UpdatePlanner::resolve_occurrence`] so they cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OccurrenceGate {
    /// Excluded by `--package`.
    NotRequested,
    /// Never writable, being restricted ([`deps_core::edit::ReportOnlyReason`]) or
    /// [`UnplannableReason::outranks_release_age_hold`]: no window or substitute applies.
    Unwritable,
    /// Requested and writable: the windows and the fallback guard decide.
    Open,
}

impl OccurrenceGate {
    fn of(
        candidate: &UpdateCandidate,
        package_filter: &[String],
        formatter: &dyn EcosystemFormatter,
    ) -> Self {
        if is_requested(
            package_filter,
            candidate_key(candidate).normalized(),
            formatter,
        ) {
            match candidate {
                UpdateCandidate::ReportOnly { .. } => Self::Unwritable,
                UpdateCandidate::Unplannable { reason, .. }
                    if reason.outranks_release_age_hold() =>
                {
                    Self::Unwritable
                }
                UpdateCandidate::Planned(_)
                | UpdateCandidate::Held { .. }
                | UpdateCandidate::Unplannable { .. } => Self::Open,
            }
        } else {
            Self::NotRequested
        }
    }
}

/// The fallback-guard request of an occurrence that [`UpdatePlanner::resolve_occurrence`] would
/// send to the fallback guard: an [`OccurrenceGate::Open`] one, held with an eligible version,
/// and with a planned fallback for exactly it. `None` for every other occurrence.
fn fallback_guard_request<'a>(
    latest_candidate: &UpdateCandidate,
    fallback_candidate: Option<&UpdateCandidate>,
    bound: &dyn FormattedDependency<'a>,
    analysis: &'a ManifestAnalysis,
    package_filter: &[String],
    freshness: deps_core::FreshnessSettings,
    now: deps_core::PublishTime,
) -> Option<HeldFallbackRequest<'a>> {
    let package_key = candidate_key(latest_candidate);
    if OccurrenceGate::of(latest_candidate, package_filter, bound.formatter())
        != OccurrenceGate::Open
    {
        return None;
    }
    let entry = declared_entry(Some(bound.dependency()), package_key, analysis);
    let cooldown = occurrence_cooldown(
        Some(bound.dependency()),
        entry.as_deref(),
        package_key,
        analysis,
        freshness,
        now,
    );
    let (CooldownDisposition::Blocked {
        newest: NewestEligible::Eligible(fallback),
        ..
    }
    | CooldownDisposition::NativeHeld {
        newest: NewestEligible::Eligible(fallback),
        ..
    }) = cooldown.disposition
    else {
        return None;
    };
    // Every declaration's entry lists the same versions.
    let available = analysis
        .cached_versions
        .get(package_key.normalized())
        .map_or(&[][..], |versions| &versions.available[..]);
    HeldFallbackRequest::new(fallback_candidate, fallback, bound, available)
}

/// `(current, target)` for a cooldown-skipped or `NotRequested` item built directly from the
/// latest view — a `Planned`, `Held` or `OneOfMultipleConstraints` candidate carries both; an
/// `Unplannable` one carries neither (an item with no concrete write target).
fn latest_current_target(candidate: &UpdateCandidate) -> (CurrentVersion, Option<ConcreteVersion>) {
    match candidate {
        UpdateCandidate::Planned(p) => (CurrentVersion::from_planned(p), Some(p.target.clone())),
        UpdateCandidate::Held {
            current, target, ..
        }
        | UpdateCandidate::ReportOnly {
            current, target, ..
        } => (
            CurrentVersion::from_planned_current(current),
            Some(target.clone()),
        ),
        UpdateCandidate::Unplannable { current, .. } => {
            (CurrentVersion::from_planned_current(current), None)
        }
    }
}

/// The skip reason of a [`CooldownHold`].
const fn held_skip_reason(hold: CooldownHold) -> SkipReason {
    match hold {
        CooldownHold::Freshness => SkipReason::WithinFreshnessCooldown,
        CooldownHold::Native => SkipReason::WithinNativeCooldown,
    }
}

/// Spec 075 FR-004 rows 1/2/3/5/8 (§6): resolves an occurrence purely from the latest view —
/// `disposition` is `NotEvaluated`/`Cleared`, or `Blocked` with no usable fallback and `latest`
/// is itself OSV-unplannable ("never demoted" by a cooldown skip). Mirrors this planner's
/// pre-#1543 `planned`/`unplannable` loop bodies exactly, minus the `is_requested` check (the
/// caller already ran it once for both views) and minus any cooldown check (the caller's
/// disposition match already decided this occurrence reaches this function at all).
fn resolve_from_latest(
    latest_candidate: UpdateCandidate,
    ignore_rules: &IgnoreRules,
) -> (CurrentVersion, Outcome, Vec<deps_core::osv::OsvId>) {
    match latest_candidate {
        UpdateCandidate::Planned(p) => {
            let target = p.target.clone();
            let current = CurrentVersion::from_planned(&p);
            let kind = current.update_kind_to(&p.target);
            if let Some(reason) = ignore_rules.skip_reason(p.key.normalized(), kind) {
                (
                    current,
                    Outcome::Skipped {
                        reason,
                        target: Some(target),
                    },
                    Vec::new(),
                )
            } else {
                (
                    current,
                    Outcome::Applied {
                        edit: p.edit,
                        target,
                    },
                    Vec::new(),
                )
            }
        }
        UpdateCandidate::Held {
            key,
            current,
            target,
            hold,
            ..
        } => {
            let current = CurrentVersion::from_planned_current(&current);
            let kind = current.update_kind_to(&target);
            let reason = ignore_rules
                .skip_reason(key.normalized(), kind)
                .unwrap_or_else(|| held_skip_reason(hold));
            (
                current,
                Outcome::Skipped {
                    reason,
                    target: Some(target),
                },
                Vec::new(),
            )
        }
        UpdateCandidate::ReportOnly {
            reason: report_only,
            key,
            current,
            target,
            ..
        } => {
            let current = CurrentVersion::from_planned_current(&current);
            let kind = current.update_kind_to(&target);
            let reason = ignore_rules
                .skip_reason(key.normalized(), kind)
                .unwrap_or_else(|| SkipReason::from_report_only(report_only));
            (
                current,
                Outcome::Skipped {
                    reason,
                    target: Some(target),
                },
                Vec::new(),
            )
        }
        UpdateCandidate::Unplannable {
            key,
            reason,
            current,
            ..
        } => {
            let outcome = if let Some(rule_reason) =
                ignore_rules.skip_reason(key.normalized(), UpdateKind::Unknown)
            {
                Outcome::Skipped {
                    reason: rule_reason,
                    target: None,
                }
            } else {
                Outcome::Skipped {
                    reason: SkipReason::NotSafelyEditable(NotEditable::Unplannable(reason)),
                    target: None,
                }
            };
            (
                CurrentVersion::from_planned_current(&current),
                outcome,
                Vec::new(),
            )
        }
    }
}

/// What a version's OSV verdict reports for a [`PlannedUpdateItem`]: its advisory ids and, when it
/// holds only through sibling release tags, the note naming them.
type OsvVerdictDetails = (
    Vec<deps_core::osv::OsvId>,
    Option<deps_core::lsp_helpers::SiblingMatchNote>,
);

/// Spec 075 FR-011/FR-012: `version`'s OSV verdict details, looked up against `status` — empty
/// unless the verdict is `Flagged` (an `Unverified` verdict has no advisory list; the call sites
/// below never reach this helper for a `Verified`/`NotApplicable` version).
fn osv_verdict_details(
    status: Option<&deps_core::osv::LatestStatusMap>,
    dep: Option<&dyn FormattedDependency<'_>>,
    vuln_keys: &deps_core::osv::VulnKeys,
    key: &PackageKey,
    version: &str,
    formatter: &dyn EcosystemFormatter,
) -> OsvVerdictDetails {
    let Some(dep) = dep else {
        return (Vec::new(), None);
    };
    match dep.latest_verdict(status, Some(vuln_keys), key, version) {
        LatestVerdict::Flagged {
            advisory_ids,
            via_sibling_tags,
            ..
        } => (
            advisory_ids,
            via_sibling_tags
                .as_ref()
                .map(|tags| deps_core::lsp_helpers::SiblingMatchNote::new(formatter, tags)),
        ),
        LatestVerdict::Unverified | LatestVerdict::Verified | LatestVerdict::NotApplicable => {
            (Vec::new(), None)
        }
    }
}

/// Records, on a default-mode `Applied` item, the versions the cooldown holds that the
/// package manager could still resolve past its target (#2115), so a regeneration rejects them,
/// and says so when the target's age cannot be checked at all.
fn with_cooldown_held(
    mut item: PlannedUpdateItem,
    dep: Option<&dyn FormattedDependency<'_>>,
    analysis: &ManifestAnalysis,
    freshness: deps_core::FreshnessSettings,
) -> PlannedUpdateItem {
    if let (Some(dep), Outcome::Applied { target, .. }) = (dep, &item.outcome) {
        let key = PackageKey::new(dep.dependency().name(), analysis.parse_result.formatter());
        if item.release_age_note.is_none() {
            item.release_age_note =
                undated_release_note(dep.dependency(), &key, analysis, target, freshness);
        }
        item.lockfile_fix
            .record_cooldown(analysis, &key, freshness, HeldEdit::Skip);
    }
    item
}

/// Spec 075 FR-007: the unified per-occurrence planner pipeline. Builds `latest_candidate`'s
/// identity once, resolves this occurrence's [`CooldownDisposition`], and — only when it is
/// `Blocked` — consults `fallback_by_key` (removed so each fallback occurrence is used at most
/// once) to pick between `latest` and the fallback candidate per spec 075 §6's decision table,
/// before running `is_requested`/`ignore_rules` exactly once against the SELECTED target.
impl UpdatePlanner<'_> {
    #[expect(
        clippy::too_many_lines,
        reason = "one decision tree over three lookup maps and the fallback candidate"
    )]
    fn resolve_occurrence(
        &mut self,
        latest_candidate: UpdateCandidate,
        key: OccurrenceKey,
        dep: Option<&dyn FormattedDependency<'_>>,
    ) -> PlannedUpdateItem {
        let writable_fallback = self.guarded.remove(&key);
        let fallback_candidate = self.fallback_by_key.remove(&key);
        let group_dep = if dep.is_none() {
            self.index.group_dep(&key)
        } else {
            None
        };
        let analysis = self.analysis;
        let formatter = self.index.formatter;
        let ignore_rules = self.ignore_rules;
        let freshness = self.freshness;
        let vuln_keys = &self.vuln_keys;
        let package_key = candidate_key(&latest_candidate).clone();
        // ASSUMPTION: colliding constraints share one release-age window, so any one stands in.
        let declaration = dep.map(|dep| dep.dependency()).or_else(|| {
            matches!(latest_candidate, UpdateCandidate::ReportOnly { .. })
                .then_some(group_dep)
                .flatten()
        });
        let entry = declared_entry(declaration, &package_key, analysis);
        // Spec 074: what GOSSIP kept from being this declaration's `latest` (#1521).
        let gossip_excluded = entry
            .as_deref()
            .and_then(|versions| versions.gossip_excluded_version.clone());

        let dependency_kind = dep.and_then(|dep| dep.dependency().kind());
        let build = |current: CurrentVersion,
                     outcome: Outcome,
                     advisory_ids: Vec<deps_core::osv::OsvId>,
                     cooldown_fallback: Option<CooldownFallbackNote>| {
            PlannedUpdateItem::new(
                package_key.declared().as_str().to_string(),
                current,
                outcome,
                advisory_ids,
                IgnoreRuleOverride::NotOverridden,
                gossip_excluded.clone(),
                cooldown_fallback,
            )
            .with_dependency_kind(dependency_kind)
        };

        let gate = OccurrenceGate::of(&latest_candidate, self.package_filter, formatter);
        if gate == OccurrenceGate::NotRequested {
            let (current, target) = latest_current_target(&latest_candidate);
            return build(
                current,
                Outcome::Skipped {
                    reason: SkipReason::NotRequested,
                    target,
                },
                Vec::new(),
                None,
            );
        }

        let OccurrenceCooldown {
            package_versions,
            native_gate,
            disposition,
        } = occurrence_cooldown(
            declaration,
            entry.as_deref(),
            &package_key,
            analysis,
            freshness,
            self.now,
        );
        let age_note = match (&disposition, &native_gate, package_versions) {
            (CooldownDisposition::NativeHeld { cooldown, .. }, Some(gate), Some(versions)) => gate
                .hold(
                    versions.published_at_of(&versions.latest),
                    &versions.latest,
                    gate.now(),
                )
                .map(|hold| ReleaseAgeNote::Held {
                    cooldown: (*cooldown).clone(),
                    hold,
                }),
            _ => None,
        };
        // No pause or substitute applies to a declaration no bulk writer may rewrite. The window
        // still shows, as a note on the skipped row.
        if gate == OccurrenceGate::Unwritable {
            let (current, outcome, advisory_ids) =
                resolve_from_latest(latest_candidate, ignore_rules);
            return build(current, outcome, advisory_ids, None).with_release_age_note(age_note);
        }
        let hold_reason = match disposition {
            CooldownDisposition::NativeHeld { .. } => SkipReason::WithinNativeCooldown,
            CooldownDisposition::Blocked {
                by: CooldownBlocker::PublishTimeUnknown,
                ..
            } => SkipReason::PublishTimeUnknown,
            CooldownDisposition::NotEvaluated
            | CooldownDisposition::Cleared
            | CooldownDisposition::Blocked {
                by: CooldownBlocker::Gossip | CooldownBlocker::Local { .. },
                ..
            } => SkipReason::WithinFreshnessCooldown,
        };
        let latest_is_osv_unplannable = matches!(
            &latest_candidate,
            UpdateCandidate::Unplannable {
                reason: UnplannableReason::LatestFlaggedByOsv | UnplannableReason::LatestUnverified,
                ..
            }
        );
        // Fix-cycle item 6 (DRY): "never demote a flagged/unverified latest" is the shared shape
        // behind rows 1/2/3/5/6/8/FR-003-reject — one closure instead of hand-rolled copies.
        // #1767: the plain flagged-`latest` row carries the sibling-tag attribution of the verdict it
        // refuses to write, like the cooldown-fallback rows that name the same verdict.
        let resolve_latest_only = |latest_candidate: UpdateCandidate| {
            let (current, outcome, advisory_ids) =
                resolve_from_latest(latest_candidate, ignore_rules);
            let sibling_match = latest_is_osv_unplannable
                .then(|| {
                    package_versions.and_then(|versions| {
                        osv_verdict_details(
                            analysis.latest_status.as_ref(),
                            dep,
                            vuln_keys,
                            &package_key,
                            versions.latest.as_str(),
                            formatter,
                        )
                        .1
                    })
                })
                .flatten();
            build(current, outcome, advisory_ids, None).with_osv_sibling_match(sibling_match)
        };
        let fallback_hold = match &disposition {
            CooldownDisposition::NativeHeld { cooldown, .. } => {
                FallbackHold::Native((*cooldown).clone())
            }
            CooldownDisposition::NotEvaluated
            | CooldownDisposition::Cleared
            | CooldownDisposition::Blocked { .. } => FallbackHold::Freshness,
        };
        // DRY (code review finding): the routine "cooldown pause, targeting whatever `latest`
        // itself carries" shape recurs across rows 4/6/(fb.target-mismatch)/(requirement rejected)/11
        // — one closure instead of five hand-rolled copies.
        let cooldown_skip_from_latest = |latest_candidate: &UpdateCandidate| {
            let (current, target) = latest_current_target(latest_candidate);
            build(
                current,
                Outcome::Skipped {
                    reason: hold_reason,
                    target,
                },
                Vec::new(),
                None,
            )
            .with_release_age_note(age_note.clone())
        };

        // "Never demote a flagged/unverified latest to a routine pause": the branch every
        // held-without-a-writable-fallback row shares.
        let hold_or_keep_attribution = |latest_candidate: UpdateCandidate| {
            if latest_is_osv_unplannable {
                resolve_latest_only(latest_candidate)
            } else {
                cooldown_skip_from_latest(&latest_candidate)
            }
        };

        match disposition {
            CooldownDisposition::NotEvaluated | CooldownDisposition::Cleared => {
                resolve_latest_only(latest_candidate)
            }
            CooldownDisposition::Blocked {
                newest: NewestEligible::NoneEligible | NewestEligible::Undetermined,
                ..
            }
            | CooldownDisposition::NativeHeld {
                newest: NewestEligible::NoneEligible | NewestEligible::Undetermined,
                ..
            } => {
                // Row 4 (a flagged/unverified latest is row 5: never demoted by a routine pause).
                hold_or_keep_attribution(latest_candidate)
            }
            // `by` (GOSSIP vs. local) is deliberately unread here: the wording difference is
            // `cooldown_disposition`'s own read-time concern (`apply_outdated_rule`), not this
            // planner's — it only ever decides fallback-vs-latest, never which blocker to name.
            CooldownDisposition::Blocked {
                by: _,
                newest: NewestEligible::Eligible(fallback),
            }
            | CooldownDisposition::NativeHeld {
                cooldown: _,
                newest: NewestEligible::Eligible(fallback),
            } => {
                let latest_version = package_versions.map(|v| v.latest.clone());
                match fallback_candidate {
                    // Row 6 (FR-009): absent from the fallback view means the fallback already
                    // satisfies the declared requirement — never silently treat that as "use
                    // latest anyway". Fix-cycle item 2/S2: never demote a flagged/unverified
                    // latest to a routine cooldown pause just because no fallback view entry
                    // exists — that regresses #1517's "never masked by cooldown" invariant.
                    None => hold_or_keep_attribution(latest_candidate),
                    Some(UpdateCandidate::Planned(_)) => {
                        // The one guard shared with the lens, run for all occurrences at once by
                        // `plan_updates`: `held_fallback_updates` refuses a target other than this
                        // occurrence's own eligible version (issue #1561 item 2, spec 076
                        // FR-022/FR-023/FR-025) and an edit that would admit a newer one.
                        if let Some(fb) = writable_fallback {
                            let edit = fb.edit.clone();
                            // Rows 7 & 9 (fix-cycle item 3/S3): `ignore_rules` now runs against
                            // the SELECTED (fallback) target unconditionally, regardless of
                            // whether latest is OSV-blocked — previously row 7 wrote the fallback
                            // edit without ever consulting `[update].ignore`.
                            let current = CurrentVersion::from_planned(&fb);
                            let kind = current.update_kind_to(&fb.target);
                            if let Some(reason) =
                                ignore_rules.skip_reason(fb.key.normalized(), kind)
                            {
                                build(
                                    current,
                                    Outcome::Skipped {
                                        reason,
                                        target: Some(fb.target.clone()),
                                    },
                                    Vec::new(),
                                    None,
                                )
                            } else if latest_is_osv_unplannable {
                                // Row 7 (FR-012/OQ3): target the fallback, keep the
                                // flagged/unverified latest's own attribution in the same row.
                                let (advisory_ids, sibling_match) =
                                    latest_version.as_ref().map_or_else(
                                        || (Vec::new(), None),
                                        |latest| {
                                            osv_verdict_details(
                                                analysis.latest_status.as_ref(),
                                                dep,
                                                vuln_keys,
                                                &package_key,
                                                latest.as_str(),
                                                formatter,
                                            )
                                        },
                                    );
                                build(
                                    current,
                                    Outcome::Applied {
                                        edit,
                                        target: fb.target,
                                    },
                                    advisory_ids,
                                    latest_version.map(|latest| {
                                        CooldownFallbackNote::AppliedInsteadOf(
                                            latest,
                                            fallback_hold,
                                        )
                                    }),
                                )
                                .with_osv_sibling_match(sibling_match)
                            } else {
                                // Row 9: the ordinary cooldown-fallback substitution.
                                build(
                                    current,
                                    Outcome::Applied {
                                        edit,
                                        target: fb.target,
                                    },
                                    Vec::new(),
                                    latest_version.map(|latest| {
                                        CooldownFallbackNote::AppliedInsteadOf(
                                            latest,
                                            fallback_hold,
                                        )
                                    }),
                                )
                            }
                        } else {
                            // FR-003 (A1) / fix-cycle item 2/S2: the compiled matcher rejects the
                            // fallback as a downgrade (or is unavailable) — never write it, and
                            // never demote a flagged/unverified latest here either.
                            hold_or_keep_attribution(latest_candidate)
                        }
                    }
                    // A fallback that is itself held cannot be written.
                    Some(UpdateCandidate::Held { .. } | UpdateCandidate::ReportOnly { .. }) => {
                        hold_or_keep_attribution(latest_candidate)
                    }
                    // FR-011: an OSV-flagged/unverified fallback must surface here even when
                    // the fallback guard (never consulted in this arm) would also reject it.
                    Some(UpdateCandidate::Unplannable {
                        reason: fb_reason, ..
                    }) => {
                        if latest_is_osv_unplannable {
                            // Row 8: both blocked — defer to latest's own attribution, exit 1,
                            // never demoted regardless of why the fallback also failed.
                            resolve_latest_only(latest_candidate)
                        } else if let Some(rule_reason) =
                            ignore_rules.skip_reason(package_key.normalized(), UpdateKind::Unknown)
                        {
                            // Fix-cycle item 4/S4: an ignored package's OSV-blocked fallback must
                            // not exit non-zero — mirrors `resolve_from_latest`'s identical
                            // Unplannable-candidate ignore-rule check (there is no concrete
                            // current/target pair here either, the same fail-closed
                            // `UpdateKind::Unknown` treatment applies).
                            build(
                                CurrentVersion::Unknown,
                                Outcome::Skipped {
                                    reason: rule_reason,
                                    target: None,
                                },
                                Vec::new(),
                                None,
                            )
                        } else if matches!(
                            fb_reason,
                            UnplannableReason::LatestFlaggedByOsv
                                | UnplannableReason::LatestUnverified
                        ) {
                            // Row 10 (FR-011): the fallback itself is OSV-blocked — exit 1, naming
                            // the fallback version, never a silent cooldown skip.
                            let (advisory_ids, sibling_match) = osv_verdict_details(
                                analysis.fallback_status.as_ref(),
                                dep,
                                vuln_keys,
                                &package_key,
                                fallback.version.as_str(),
                                formatter,
                            );
                            let (current, _) = latest_current_target(&latest_candidate);
                            build(
                                current,
                                Outcome::Skipped {
                                    reason: SkipReason::NotSafelyEditable(
                                        NotEditable::Unplannable(fb_reason),
                                    ),
                                    target: Some(fallback.version.clone()),
                                },
                                advisory_ids,
                                Some(CooldownFallbackNote::Blocked {
                                    version: fallback.version.clone(),
                                }),
                            )
                            .with_osv_sibling_match(sibling_match)
                        } else {
                            // Row 11: fallback blocked by a non-OSV structural reason.
                            cooldown_skip_from_latest(&latest_candidate)
                        }
                    }
                }
            }
        }
    }
}

/// Error applying an [`UpdatePlan`] to disk.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// The manifest changed on disk between planning and writing (FR-019) — the byte-compare
    /// against the content the plan's ranges were computed against failed.
    #[error("{path} changed on disk since it was read; aborting without writing")]
    StaleManifest {
        /// The manifest path.
        path: std::path::PathBuf,
    },
    /// Re-reading the manifest for the TOCTOU check failed.
    #[error("failed to re-read {path}: {source}")]
    Read {
        /// The manifest path.
        path: std::path::PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// [`deps_core::fs_probe::write_atomic`] failed (including a symlink refusal).
    #[error("failed to write {path}: {source}")]
    Write {
        /// The manifest path.
        path: std::path::PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// Deduplicates `items`' [`Outcome::Applied`] edits by span in place, demoting any item whose
/// edit was dropped as an overlap to
/// [`Outcome::Skipped`] with reason [`SkipReason::OverlapsAnotherEdit`].
///
/// Spec 075 FR-015: [`plan_updates`] now calls this itself, after per-occurrence view
/// selection, over its own chosen `PlannedUpdate`s — the correct place for this pass to run
/// (never over both the latest and fallback views' raw candidates together). Still
/// load-bearing for [`security::plan_security_updates`], which does not dedup its own
/// `Applied` items (two vulnerable occurrences of one name can share a span), and for
/// `main.rs`'s own defensive call after either planner returns. Without this,
/// [`apply_plan`]'s own dedup pass could silently drop an edit a planner had already reported
/// `applied`, breaking the "`applied` implies written" invariant `--format json` consumers
/// rely on (critic finding M2). Call this on a planner's output before reporting/rendering
/// it, not after — the whole point is that the *reported* outcome must match what
/// [`apply_plan`] will actually write.
pub fn dedup_applied_items(items: &mut [PlannedUpdateItem]) {
    struct Indexed {
        index: usize,
        edit: ManifestEdit,
    }
    impl EditSpan for Indexed {
        fn start(&self) -> (u32, u32) {
            self.edit.start()
        }
        fn end(&self) -> (u32, u32) {
            self.edit.end()
        }
    }

    let indexed: Vec<Indexed> = items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| match &item.outcome {
            Outcome::Applied { edit, .. } => Some(Indexed {
                index,
                edit: edit.clone(),
            }),
            _ => None,
        })
        .collect();
    let kept_indices: std::collections::HashSet<usize> =
        dedup_overlapping_edits(indexed, "deps-cli update dedup_applied_items")
            .into_iter()
            .map(|indexed| indexed.index)
            .collect();

    for (index, item) in items.iter_mut().enumerate() {
        if !kept_indices.contains(&index)
            && let Outcome::Applied { target, .. } = &item.outcome
        {
            item.outcome = Outcome::Skipped {
                reason: SkipReason::OverlapsAnotherEdit,
                target: Some(target.clone()),
            };
        }
    }
}

/// The externally maintained lock files that `plan`'s applied edits leave stale, because they
/// record a ref the edit rewrites and deps-cli never writes them.
#[must_use]
pub fn stale_external_locks(
    plan: &UpdatePlan,
    parsed: &dyn deps_core::ParseResult,
) -> std::collections::HashSet<deps_core::ExternalLock> {
    let edits = plan.applied_edits();
    parsed
        .dependencies()
        .into_iter()
        .filter(|dep| {
            dep.version_range()
                .is_some_and(|range| edits.iter().any(|edit| edit.range.start == range.start))
        })
        .filter_map(deps_core::Dependency::external_lock)
        .collect()
}

/// `original_content` with the edits of every `Applied` item of `plan`.
///
/// Defensive: `dedup_applied_items` should already have run over `plan`, so the overlap dedup here
/// is normally a no-op — kept as a safety net, not the primary mechanism.
pub(crate) fn planned_manifest(plan: &UpdatePlan, original_content: &str) -> String {
    let edits = dedup_overlapping_edits(plan.applied_edits(), "deps-cli update");
    apply_edits(original_content, &edits)
}

/// Applies `plan`'s [`Outcome::Applied`] edits to `path`, whose content the plan's ranges
/// were computed against was `original_content` (FR-016 through FR-020).
///
/// Always re-reads and byte-compares `path` against `original_content` before writing (FR-019)
/// — even under `dry_run`, so a `--dry-run` report never claims success for a plan a following
/// real run would actually reject. [`crate::format::DryRun::Yes`] skips the
/// [`deps_core::fs_probe::write_atomic`] call itself; so does a plan whose edits would produce
/// byte-identical content (no `Applied` items, or all-no-op edits) — skipping an unnecessary
/// rewrite avoids churning the file's mtime/inode for file watchers and rebuild systems (critic
/// finding M3).
///
/// # Errors
///
/// Returns [`ApplyError::StaleManifest`] if `path`'s content no longer matches
/// `original_content`, [`ApplyError::Read`] if the re-read fails, or [`ApplyError::Write`] if
/// [`deps_core::fs_probe::write_atomic`] fails (including refusing a symlinked `path`).
pub fn apply_plan(
    plan: &UpdatePlan,
    path: &std::path::Path,
    original_content: &str,
    dry_run: crate::format::DryRun,
) -> Result<(), ApplyError> {
    let new_content = planned_manifest(plan, original_content);

    let reread = deps_core::fs_probe::read_to_string_capped(path, crate::MAX_MANIFEST_FILE_SIZE)
        .map_err(|source| ApplyError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    if reread.as_deref() != Some(original_content) {
        return Err(ApplyError::StaleManifest {
            path: path.to_path_buf(),
        });
    }

    if dry_run == crate::format::DryRun::Yes || new_content == original_content {
        return Ok(());
    }

    deps_core::fs_probe::write_atomic(path, &new_content).map_err(|source| ApplyError::Write {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use deps_core::lsp_helpers::RecognisedRequirement;
    fn run_of(plan: &UpdatePlan) -> UpdateRun {
        UpdateRun {
            plan: plan.clone(),
            lockfile: regen::LockfileOutcome::NotApplicable(
                regen::NotApplicableReason::NothingApplied,
            ),
        }
    }

    use super::*;
    use deps_core::edit::writable_fallback_edit;
    use deps_core::licenses::LicensePolicy;
    use deps_core::lsp_helpers::{CachedVersionsMap, DependencyFormatter};
    use deps_core::native_cooldown::{
        NativeCooldown, NativeCooldownSource, NativeLimit, TimeSpanValue, parse_time_span,
    };
    use deps_core::parser::DependencySource;
    use deps_core::position::{Position, Range};
    use deps_core::test_util::stub_document_with;
    use deps_core::{Dependency, EcosystemId, PackageVersions, ParseResult, TypedParseResult};
    use std::assert_matches;
    use std::collections::{HashMap, HashSet};

    const STUB_FORMATTER: deps_core::test_util::StubFormatter =
        deps_core::test_util::StubFormatter::new().with_package_url_prefix("");

    /// Issue #1593 critic M5: a `Declared` current version must never classify as anything
    /// but `Unknown` — guards against a future caller feeding it into a classification path
    /// (e.g. `ignore_rules.skip_reason`) that starts treating a declared range as comparable.
    #[test]
    fn test_current_version_declared_update_kind_is_always_unknown() {
        let declared = CurrentVersion::Declared(deps_core::VersionReq::new("^1.0"));
        assert_eq!(
            declared.update_kind_to(&ConcreteVersion::from("2.0.0")),
            UpdateKind::Unknown
        );
    }

    /// Issue #1833: an unpublished tag pin (`PlannedCurrent::Declared`) renders as
    /// written instead of an empty column; resolved wins over declared; neither stays empty.
    #[test]
    fn test_current_version_from_planned_prefers_resolved_then_declared() {
        let planned = |current: PlannedCurrent| PlannedUpdate {
            key: deps_core::test_util::package_key("actions/checkout"),
            name_range: Range::default(),
            current,
            target: ConcreteVersion::from("v7.0.1"),
            edit: ManifestEdit {
                range: Range::default(),
                new_text: "v7.0.1".to_string(),
            },
        };

        let resolved = CurrentVersion::from_planned(&planned(PlannedCurrent::Resolved(
            ConcreteVersion::from("v4.2.2"),
        )));
        assert_eq!(resolved.render_text(), "v4.2.2");

        let declared = CurrentVersion::from_planned(&planned(PlannedCurrent::Declared(
            deps_core::VersionReq::new("V4.2.2"),
        )));
        assert_eq!(declared.render_text(), "V4.2.2");
        assert_eq!(
            declared.update_kind_to(&ConcreteVersion::from("v7.0.1")),
            UpdateKind::Unknown
        );

        let unknown = CurrentVersion::from_planned(&planned(PlannedCurrent::Unresolved));
        assert_eq!(unknown, CurrentVersion::Unknown);
        assert_eq!(unknown.render_text(), "");
    }

    /// Issue #1833 (tester G3), planner level: an unpublished GitHub Actions tag pin reports
    /// its declared tag as `current`, and `[update].ignore` still classifies it `Unknown`
    /// (a `patch`-only rule skips it fail-closed; a resolved `4.2.2 -> 7.0.1` would be
    /// `Major` and pass).
    #[test]
    fn test_plan_updates_unpublished_pin_reports_declared_current_and_stays_unknown() {
        const UNPUBLISHED: deps_core::test_util::StubFormatter =
            deps_core::test_util::StubFormatter::new()
                .with_package_url_prefix("")
                .with_unpublished_pin_resolution();
        let content = "actions/checkout = \"4.2.2\"\n";
        let make_analysis = || {
            let mut analysis = test_analysis_with(
                vec![test_dep(
                    "actions/checkout",
                    "4.2.2",
                    Range::new(Position::new(0, 20), Position::new(0, 25)),
                )],
                cached("actions/checkout", "7.0.1"),
                UNPUBLISHED.for_dependency::<TestDep>(),
            );
            analysis.ecosystem_id = EcosystemId::GithubActions;
            analysis
        };

        let plan = plan_updates_no_cooldown(&make_analysis(), content, &[], &IgnoreRules::empty());
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].current.render_text(), "4.2.2");
        assert_matches!(plan.items[0].outcome, Outcome::Applied { .. });

        let patch_only = IgnoreRules::new(
            vec![crate::config::IgnoreRule {
                name: "actions/checkout".to_string(),
                update_types: Some(vec![crate::config::UpdateTypeToken::Patch]),
            }],
            &UNPUBLISHED,
        );
        let ignored = plan_updates_no_cooldown(&make_analysis(), content, &[], &patch_only);
        assert_eq!(ignored.items[0].current.render_text(), "4.2.2");
        assert_matches!(
            ignored.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::IgnoreRule,
                ..
            }
        );
    }

    struct TestDep {
        name: PackageName,
        version_req: deps_core::VersionReq,
        version_range: Range,
        native_cooldown: Option<NativeCooldown>,
    }
    deps_core::impl_unprobed_dependency!(TestDep);
    impl Dependency for TestDep {
        fn name(&self) -> &PackageName {
            &self.name
        }
        fn name_range(&self) -> Range {
            Range::default()
        }
        fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
            Some(&self.version_req)
        }
        fn version_range(&self) -> Option<Range> {
            Some(self.version_range)
        }
        fn source(&self) -> DependencySource {
            DependencySource::Registry
        }
        fn native_cooldown(&self) -> Option<&NativeCooldown> {
            self.native_cooldown.as_ref()
        }
    }

    struct TestParseResult {
        deps: Vec<TestDep>,
        uri: url::Url,
    }
    impl ParseResult for TestParseResult {
        fn dependencies(&self) -> Vec<&dyn Dependency> {
            self.deps.iter().map(|d| d as &dyn Dependency).collect()
        }
        fn workspace_root(&self) -> Option<&std::path::Path> {
            None
        }
        fn uri(&self) -> &url::Url {
            &self.uri
        }
    }
    impl TypedParseResult for TestParseResult {
        type Dep = TestDep;

        fn own_dependencies(&self) -> &[TestDep] {
            &self.deps
        }
    }

    fn test_dep(name: &str, req: &str, range: Range) -> TestDep {
        TestDep {
            name: PackageName::new(name),
            version_req: deps_core::VersionReq::new(req),
            version_range: range,
            native_cooldown: None,
        }
    }

    /// Spec 099: a native window whose publish-date lookup was cut skips the update even with
    /// freshness disabled.
    #[test]
    fn test_plan_updates_native_window_with_cut_lookup_is_skipped_without_freshness() {
        let Ok(TimeSpanValue::Span(span)) = parse_time_span("7 days") else {
            unreachable!("fixture span parses");
        };
        let mut dep = test_dep(
            "serde",
            "1.0.0",
            Range::new(Position::new(0, 9), Position::new(0, 14)),
        );
        dep.native_cooldown = Some(NativeCooldown::new(
            NativeLimit::MinAge(span),
            NativeCooldownSource::NpmMinReleaseAge,
        ));
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.2.0")
                .with_missing_publish_time(deps_core::MissingPublishTime::LookupCut),
        );

        let plan = plan_updates(
            &test_analysis(vec![dep], versions),
            "serde = \"1.0.0\"\n",
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Disabled,
            deps_core::PublishTime::now(),
        );

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::PublishTimeUnknown,
                ..
            }
        );
    }

    /// Spec 076 T004/M6: a [`ManifestReparse`] stub that must never actually be called — for
    /// fixtures whose disposition never reaches [`deps_core::lsp_helpers::fallback_edit_excludes_newer`]'s re-parse
    /// phase (freshness disabled, no fallback candidate, or the fallback view's own OSV/
    /// structural rejection resolves the occurrence before the guard ever runs).
    fn never_reparse(_content: &str) -> Option<Box<dyn ParseResult>> {
        unreachable!("this fixture's disposition must never reach the fallback-edit re-parse phase")
    }

    /// Spec 076 M6: shared `ManifestReparse` test stub for this module's quoted-version,
    /// one-dependency-per-line fixtures (`name = "X"`). Rebuilds each `deps` entry's occurrence
    /// by reading back whatever version text now sits between ITS OWN quotes in the edited
    /// content, at the SAME position its original `version_range.start` had — genuinely
    /// reflects the edit `plan_updates` applied, rather than hard-coding the expected target
    /// (mirrors production `EcosystemReparse`'s re-parse-the-actual-edit contract).
    fn reparse_quoted_deps(deps: Vec<(&'static str, Position)>) -> impl ManifestReparse {
        move |edited_content: &str| -> Option<Box<dyn ParseResult>> {
            let rebuilt: Vec<TestDep> = deps
                .iter()
                .map(|&(name, start)| {
                    let line = edited_content.lines().nth(start.line as usize)?;
                    let rest = line.get(start.character as usize..)?;
                    let version_len = rest.find('"')?;
                    let version = rest.get(..version_len)?;
                    Some(TestDep {
                        name: PackageName::new(name),
                        version_req: deps_core::VersionReq::new(version),
                        native_cooldown: None,
                        version_range: Range::new(
                            start,
                            Position::new(
                                start.line,
                                start.character + u32::try_from(version_len).ok()?,
                            ),
                        ),
                    })
                })
                .collect::<Option<_>>()?;
            Some(Box::new(TestParseResult {
                deps: rebuilt,
                uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
            }) as Box<dyn ParseResult>)
        }
    }

    /// [`plan_updates`] with freshness cooldown filtering disabled — the pre-#1525 behavior
    /// every test not specifically about that filter wants.
    ///
    /// Critique M5: actually passes [`deps_core::FreshnessSettings::Disabled`], not
    /// [`deps_core::FreshnessSettings::default`] (which is enabled — a prior version of this
    /// helper passed that and only happened to work because every fixture omitted
    /// `published_at`; a fixture that later set one via [`PackageVersions::with_published_at`]
    /// would have been silently skipped instead of applied).
    fn plan_updates_no_cooldown(
        analysis: &ManifestAnalysis,
        content: &str,
        package_filter: &[String],
        ignore_rules: &IgnoreRules,
    ) -> UpdatePlan {
        plan_updates(
            analysis,
            content,
            &never_reparse,
            package_filter,
            ignore_rules,
            deps_core::FreshnessSettings::Disabled,
            deps_core::PublishTime::now(),
        )
    }

    fn test_analysis(deps: Vec<TestDep>, cached: CachedVersionsMap) -> ManifestAnalysis {
        test_analysis_with(deps, cached, STUB_FORMATTER.for_dependency::<TestDep>())
    }

    /// [`test_analysis`] whose document is bound to `formatter`, which must be the formatter the
    /// test also hands to [`plan_updates`].
    fn test_analysis_with<F: DependencyFormatter<Dep = TestDep>>(
        deps: Vec<TestDep>,
        cached: CachedVersionsMap,
        formatter: F,
    ) -> ManifestAnalysis {
        ManifestAnalysis {
            parse_result: stub_document_with(
                TestParseResult {
                    deps,
                    uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
                },
                formatter,
                EcosystemId::Cargo,
            ),
            uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
            now: deps_core::PublishTime::now(),
            ecosystem_id: EcosystemId::Cargo,
            cached_versions: cached,
            resolved_versions: HashMap::new(),
            resolved_version_candidates: HashMap::new(),
            outcomes: deps_core::lsp_helpers::DependencyOutcomes::new(),
            vulnerabilities: None,
            latest_status: None,
            fallback_status: None,
            cooldown_fallback_view: None,
            gossip_findings: HashMap::new(),
            licenses: HashMap::new(),
            license_policy: LicensePolicy::default(),
            license_source: deps_core::LicenseSource::default(),
            network: deps_core::NetworkMode::Online,
            fetch_failed: HashSet::new(),
            registry_unreachable: false,
            license_fetch_incomplete: false,
            probe_report: deps_core::lsp_helpers::ProbeReport::default(),
        }
    }

    fn cached(name: &str, latest: &str) -> CachedVersionsMap {
        let mut map = HashMap::new();
        map.insert(
            NormalizedName::for_test(name),
            PackageVersions::latest_only(latest),
        );
        map
    }

    /// Issue #1525: a `latest` published within `freshness.cooldown_secs` of `now` must be
    /// skipped as the update target in default mode, not silently applied — the empirically
    /// verified bug (`deps-cli update --cooldown N --dry-run` had no effect at all).
    #[test]
    fn test_plan_updates_within_freshness_cooldown_is_skipped() {
        let content = "serde = \"1.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_000); // 1000s old
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.2.0").with_published_at(published_at),
        );
        let analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(2_000), // wider than the 1000s age above
            },
            now,
        );

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            }
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_CLEAN,
            "an automatic freshness-cooldown pause must not fail the run"
        );
    }

    /// #2115: a default-mode `Applied` item records the versions inside the cooldown window that
    /// the package manager could still resolve past its target, so a regeneration can reject them.
    #[test]
    fn test_plan_updates_applied_item_records_the_cooldown_held_versions() {
        let content = "serde = \"1.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let window = deps_core::CooldownWindow::from_secs(2_000);
        let mut versions = cached("serde", "1.0.1");
        versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::new(
                ConcreteVersion::from("1.0.1"),
                std::sync::Arc::from(vec![
                    ConcreteVersion::from("1.0.2"),
                    ConcreteVersion::from("1.0.1"),
                ]),
            )
            .with_published_at(deps_core::PublishTime::from_unix_secs(1_000))
            .with_publish_times(std::sync::Arc::from(vec![
                Some(deps_core::PublishTime::from_unix_secs(9_500)),
                Some(deps_core::PublishTime::from_unix_secs(1_000)),
            ])),
        );
        let mut analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );
        analysis.now = now;

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled { cooldown: window },
            now,
        );

        assert_eq!(plan.items.len(), 1);
        assert_matches!(plan.items[0].outcome, Outcome::Applied { .. });
        assert_eq!(
            plan.items[0].lockfile_fix.cooldown_held,
            vec![HeldRelease {
                version: ConcreteVersion::from("1.0.2"),
                cause: HoldCause::InsideWindow,
            }]
        );
        assert_eq!(plan.items[0].lockfile_fix.cooldown_window, Some(window));
        assert_eq!(plan.items[0].lockfile_fix.held_edit, HeldEdit::Skip);
    }

    /// The same fixture, but `freshness.enabled = false`: the cooldown filter must be a
    /// complete no-op, mirroring how the local heuristic is opt-out everywhere else.
    #[test]
    fn test_plan_updates_freshness_disabled_ignores_cooldown() {
        let content = "serde = \"1.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_000);
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.2.0").with_published_at(published_at),
        );
        let analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Disabled,
            now,
        );

        assert_eq!(plan.items.len(), 1);
        assert_matches!(plan.items[0].outcome, Outcome::Applied { .. });
    }

    /// Issue #1521 item 1: `update`'s output must attribute a GOSSIP-cooldown-excluded newer
    /// version on its `PlannedUpdateItem`, mirroring `check`'s equivalent message attribution.
    #[test]
    fn test_plan_updates_surfaces_gossip_excluded_version() {
        let content = "serde = \"1.0.0\"\n";
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.2.0")
                .with_gossip_excluded_version(deps_core::ConcreteVersion::new("2.0.0")),
        );
        let analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        assert_eq!(plan.items.len(), 1);
        assert_matches!(plan.items[0].outcome, Outcome::Applied { .. });
        assert_eq!(
            plan.items[0].gossip_excluded_version,
            Some(deps_core::ConcreteVersion::new("2.0.0"))
        );
        // Tester finding: an exact-suffix assertion (not just `.contains`) catches future
        // wording drift between this literal and `crate::report::to_finding`'s identical one.
        assert_eq!(
            plan.items[0].reason(),
            "update applied (a newer version was excluded from this pick by an active GOSSIP cooldown finding)"
        );
    }

    /// #2721: a version GOSSIP excluded belongs to one build, so only the declaration of that
    /// build is told about it.
    #[cfg(feature = "maven")]
    #[tokio::test]
    async fn test_plan_updates_attributes_gossip_only_to_the_excluded_build() {
        use deps_core::Ecosystem as _;

        let dependency = |version: &str| {
            format!(
                "<dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId>\
                 <version>{version}</version></dependency>\n"
            )
        };
        let content = format!(
            "<project><dependencies>\n{}{}</dependencies></project>\n",
            dependency("31.1-jre"),
            dependency("31.1-android"),
        );
        let available = ["33.9.0-jre", "33.8.0-jre", "33.8.0-android"];
        let versions = HashMap::from([(
            NormalizedName::for_test("com.google.guava:guava"),
            PackageVersions::new(
                "33.8.0-jre".into(),
                available.map(ConcreteVersion::new).into(),
            )
            .with_gossip_excluded_version(ConcreteVersion::new("33.9.0-jre")),
        )]);
        let mut analysis = test_analysis(vec![], versions);
        analysis.ecosystem_id = EcosystemId::Maven;
        let cache = std::sync::Arc::new(deps_core::HttpCache::new());
        analysis.parse_result = std::sync::Arc::new(deps_engine::setup::MavenEcosystem::new(cache))
            .parse_manifest(&content, &deps_core::test_util::test_uri("/test/pom.xml"))
            .await
            .expect("pom.xml parses");

        let plan = plan_updates_no_cooldown(&analysis, &content, &[], &IgnoreRules::empty());

        let excluded: Vec<_> = plan
            .items
            .iter()
            .map(|item| item.gossip_excluded_version.clone())
            .collect();
        assert_eq!(
            excluded,
            [Some(ConcreteVersion::new("33.9.0-jre")), None],
            "{:?}",
            plan.items
        );
    }

    /// #2721: a release GOSSIP excluded is not written to the declaration of its build either,
    /// although the package-wide "latest" belongs to the other build.
    #[cfg(feature = "maven")]
    #[tokio::test]
    async fn test_plan_updates_never_writes_the_gossip_excluded_release_of_a_build() {
        use deps_core::Ecosystem as _;

        let content = "<project><dependencies>\n<dependency><groupId>com.google.guava</groupId>\
                       <artifactId>guava</artifactId><version>31.1-android</version></dependency>\n\
                       </dependencies></project>\n";
        let available = [
            "33.9.0-android",
            "33.8.0-jre",
            "33.8.0-android",
            "31.1-android",
        ];
        let versions = HashMap::from([(
            NormalizedName::for_test("com.google.guava:guava"),
            PackageVersions::new(
                "33.8.0-jre".into(),
                available.map(ConcreteVersion::new).into(),
            )
            .with_gossip_excluded_version(ConcreteVersion::new("33.9.0-android")),
        )]);
        let mut analysis = test_analysis(vec![], versions);
        analysis.ecosystem_id = EcosystemId::Maven;
        let cache = std::sync::Arc::new(deps_core::HttpCache::new());
        analysis.parse_result = std::sync::Arc::new(deps_engine::setup::MavenEcosystem::new(cache))
            .parse_manifest(content, &deps_core::test_util::test_uri("/test/pom.xml"))
            .await
            .expect("pom.xml parses");

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_eq!(
            plan.items[0].target(),
            Some(&ConcreteVersion::new("33.8.0-android")),
            "{:?}",
            plan.items[0]
        );
        assert_eq!(
            plan.items[0].gossip_excluded_version,
            Some(ConcreteVersion::new("33.9.0-android"))
        );
    }

    /// Critique M1: when both the local freshness cooldown and a GOSSIP cooldown exclusion
    /// apply to the same candidate, the freshness skip wins the `outcome` decision (no
    /// per-version publish-time list exists here to reconsider the pick), but the GOSSIP
    /// attribution must still surface on the item — previously it was hardcoded to `None` on
    /// every skip branch, silently dropping which version GOSSIP had already excluded.
    #[test]
    fn test_plan_updates_freshness_cooldown_takes_precedence_but_keeps_gossip_attribution() {
        let content = "serde = \"1.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_000); // 1000s old
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.2.0")
                .with_published_at(published_at)
                .with_gossip_excluded_version(deps_core::ConcreteVersion::new("2.0.0")),
        );
        let analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(2_000), // wider than the 1000s age above
            },
            now,
        );

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "the local cooldown skip must win the outcome decision"
        );
        assert_eq!(
            plan.items[0].gossip_excluded_version,
            Some(deps_core::ConcreteVersion::new("2.0.0")),
            "the GOSSIP attribution must survive the cooldown skip, not be silently dropped"
        );
        let reason = plan.items[0].reason();
        assert!(
            reason.contains("freshness cooldown window") && reason.contains("GOSSIP cooldown"),
            "got: {reason}"
        );
    }

    /// US-001: multiple outdated dependencies, one already at latest.
    #[test]
    fn test_plan_updates_us001_multiple_outdated_one_up_to_date() {
        let content = "serde = \"1.0.0\"\ntokio = \"1.0.0\"\nlibc = \"1.2.0\"\n";
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("tokio"),
            PackageVersions::latest_only("1.3.0"),
        );
        versions.insert(
            NormalizedName::for_test("libc"),
            PackageVersions::latest_only("1.2.0"),
        );
        let analysis = test_analysis(
            vec![
                test_dep(
                    "serde",
                    "1.0.0",
                    Range::new(Position::new(0, 9), Position::new(0, 14)),
                ),
                test_dep(
                    "tokio",
                    "1.0.0",
                    Range::new(Position::new(1, 9), Position::new(1, 14)),
                ),
                test_dep(
                    "libc",
                    "1.2.0",
                    Range::new(Position::new(2, 8), Position::new(2, 13)),
                ),
            ],
            versions,
        );

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());
        let applied: Vec<&str> = plan
            .items
            .iter()
            .filter(|i| matches!(i.outcome, Outcome::Applied { .. }))
            .map(|i| i.name.as_str())
            .collect();
        assert_eq!(
            applied.len(),
            2,
            "serde and tokio are outdated, libc is not: {applied:?}"
        );
        assert!(applied.contains(&"serde"));
        assert!(applied.contains(&"tokio"));
        assert!(
            !plan.items.iter().any(|i| i.name == "libc"),
            "an up-to-date dependency must never appear as a candidate at all"
        );
    }

    /// Issue #1517 critique S6: no test covered `plan_updates`/`collect_update_candidates`'s
    /// actual gate on a `Flagged` OSV verdict for the registry's cached "latest" — this pins
    /// the whole wiring end to end: the candidate must come back
    /// `Skipped(NotSafelyEditable(LatestFlaggedByOsv))`, never `Applied`, and
    /// `deps_cli::exit::update_exit_code` must treat that as a nonzero (policy-violation) exit,
    /// the same as any other `NotSafelyEditable` reason.
    #[test]
    fn test_plan_updates_refuses_a_flagged_latest() {
        use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};

        let content = "serde = \"1.0.0\"\n";
        let versions = cached("serde", "1.2.0");
        let mut analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );
        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            deps_core::test_util::vuln_key("serde"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.2.0"),
                advisory_ids: Capped::new(vec![deps_core::test_util::osv_id("MAL-2026-00001")], 1),
                worst_severity: Some(VulnSeverity::Malicious),
                via_sibling_tags: None,
            },
        );
        analysis.latest_status = Some(latest_status);

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::LatestFlaggedByOsv
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION,
            "a flagged latest must never exit clean"
        );
    }

    /// #1767: a flagged `latest` that holds only through sibling release tags names them in the
    /// item's reason and `osv_sibling_match`.
    #[test]
    fn test_plan_updates_flagged_latest_via_sibling_tags_names_the_tags() {
        use deps_core::osv::{Capped, LatestStatusMap, MatchedTags, UpgradeStatus, VulnSeverity};

        let content = "serde = \"1.0.0\"\n";
        let mut analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            cached("serde", "1.2.0"),
        );
        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            deps_core::test_util::vuln_key("serde"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.2.0"),
                advisory_ids: Capped::new(
                    vec![deps_core::test_util::osv_id("GHSA-xxxx-yyyy-zzzz")],
                    1,
                ),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: Some(MatchedTags::new(ConcreteVersion::new("v1.2.1"), vec![])),
            },
        );
        analysis.latest_status = Some(latest_status);

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        let item = &plan.items[0];
        let note = item
            .osv_sibling_match
            .as_ref()
            .expect("sibling attribution");
        assert_eq!(note.tags().iter().next().unwrap().as_str(), "v1.2.1");
        assert!(
            item.reason().ends_with("(matched tag v1.2.1)"),
            "{}",
            item.reason()
        );
    }

    /// Critique M3 (the `LatestFlaggedByOsv` exception): a locally-fresh `latest` that is
    /// *also* OSV-flagged must still surface as `NotSafelyEditable(LatestFlaggedByOsv)` — the
    /// cooldown skip's "not a real recommendation yet, wait" framing must never demote a
    /// confirmed-malicious verdict to a routine, exit-0 pause.
    #[test]
    fn test_plan_updates_flagged_latest_is_never_masked_by_cooldown() {
        use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};

        let content = "serde = \"1.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_000); // 1000s old, in-window
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.2.0").with_published_at(published_at),
        );
        let mut analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );
        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            deps_core::test_util::vuln_key("serde"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.2.0"),
                advisory_ids: Capped::new(vec![deps_core::test_util::osv_id("MAL-2026-00001")], 1),
                worst_severity: Some(VulnSeverity::Malicious),
                via_sibling_tags: None,
            },
        );
        analysis.latest_status = Some(latest_status);

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(2_000),
            },
            now,
        );

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::LatestFlaggedByOsv
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            plan.items[0].target(),
            None,
            "an Unplannable candidate has no concrete target"
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION,
            "a flagged latest must never exit clean, even when also within cooldown"
        );
    }

    /// Code-review finding (post-M3): `UnplannableReason::LatestUnverified`'s own doc says it
    /// "fails closed the same way `LatestFlaggedByOsv` does... never distinguishable from a
    /// flagged one at write time" — the M3 exception must therefore cover both variants, not
    /// only `LatestFlaggedByOsv`. Before this fix, a locally-fresh `latest` with an unverified
    /// OSV check was silently reclassified from `NotSafelyEditable(LatestUnverified)` (exit 1)
    /// to `WithinFreshnessCooldown` (exit 0).
    #[test]
    fn test_plan_updates_unverified_latest_is_never_masked_by_cooldown() {
        use deps_core::osv::LatestStatusMap;

        let content = "serde = \"1.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_000); // 1000s old, in-window
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.2.0").with_published_at(published_at),
        );
        let mut analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );
        // `Some(&empty map)`: OSV checking is on, but nothing has verified this dependency's
        // latest yet — the pre-phase-B state, distinct from `None` (checking disabled/offline).
        analysis.latest_status = Some(LatestStatusMap::new());

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(2_000),
            },
            now,
        );

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::LatestUnverified
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION,
            "an unverified latest must never exit clean, even when also within cooldown"
        );
    }

    /// #2402: a span that can never be rewritten is reported as such even while `latest` is
    /// inside the cooldown, since waiting would not make the row writable.
    #[test]
    fn test_plan_updates_non_literal_span_within_cooldown_reports_the_span_not_the_hold() {
        let content = "tokio = \"weird\"\n"; // literal mismatch -> NonLiteralSpan
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_000);
        let versions_map = {
            let mut map = cached("tokio", "2.0.0");
            map.insert(
                NormalizedName::for_test("tokio"),
                PackageVersions::latest_only("2.0.0").with_published_at(published_at),
            );
            map
        };
        let analysis = test_analysis(
            vec![test_dep(
                "tokio",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions_map,
        );

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(2_000),
            },
            now,
        );

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::NonLiteralSpan
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION
        );
    }

    /// Issue #1517 critique S6: same as the flagged case above, for an `Unverified` OSV
    /// verdict (no phase-B/scan result for this dependency at all) — the shared gate must
    /// fail closed the same way, not only for a confirmed-malicious `Flagged` verdict.
    #[test]
    fn test_plan_updates_refuses_an_unverified_latest() {
        use deps_core::osv::LatestStatusMap;

        let content = "serde = \"1.0.0\"\n";
        let versions = cached("serde", "1.2.0");
        let mut analysis = test_analysis(
            vec![test_dep(
                "serde",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );
        // `Some(&empty map)`: OSV checking is on, but nothing has verified this dependency's
        // latest yet — the pre-phase-B state, distinct from `None` (checking disabled/offline).
        analysis.latest_status = Some(LatestStatusMap::new());

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::LatestUnverified
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION,
            "an unverified latest must never exit clean"
        );
    }

    /// US-002: `--package` narrows the update set; the excluded dependency is still reported.
    #[test]
    fn test_plan_updates_us002_package_filter_narrows_to_one() {
        let content = "serde = \"1.0.0\"\ntokio = \"1.0.0\"\n";
        let mut versions = cached("serde", "1.2.0");
        versions.insert(
            NormalizedName::for_test("tokio"),
            PackageVersions::latest_only("1.3.0"),
        );
        let analysis = test_analysis(
            vec![
                test_dep(
                    "serde",
                    "1.0.0",
                    Range::new(Position::new(0, 9), Position::new(0, 14)),
                ),
                test_dep(
                    "tokio",
                    "1.0.0",
                    Range::new(Position::new(1, 9), Position::new(1, 14)),
                ),
            ],
            versions,
        );

        let plan = plan_updates_no_cooldown(
            &analysis,
            content,
            &["serde".to_string()],
            &IgnoreRules::empty(),
        );

        let serde_item = plan.items.iter().find(|i| i.name == "serde").unwrap();
        assert_matches!(serde_item.outcome, Outcome::Applied { .. });
        let tokio_item = plan.items.iter().find(|i| i.name == "tokio").unwrap();
        assert_matches!(
            tokio_item.outcome,
            Outcome::Skipped {
                reason: SkipReason::NotRequested,
                ..
            }
        );
    }

    /// US-004 default-mode half: an `update_types`-scoped ignore rule skips a major bump.
    #[test]
    fn test_plan_updates_us004_ignore_rule_skips_major_bump() {
        let content = "tokio = \"1.0.0\"\n";
        let versions = cached("tokio", "2.0.0");
        let analysis = test_analysis(
            vec![test_dep(
                "tokio",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );
        let ignore_rules = crate::update::ignore::IgnoreRules::new(
            vec![crate::config::IgnoreRule {
                name: "tokio".to_string(),
                update_types: Some(vec![crate::config::UpdateTypeToken::Major]),
            }],
            &STUB_FORMATTER,
        );

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &ignore_rules);

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::IgnoreRule,
                ..
            }
        );
    }

    /// Code review finding 1: an `Unplannable` candidate (here, a `NonLiteralSpan` — the
    /// content at `version_range` does not match the declared requirement text) that also
    /// matches an `[update].ignore` rule must be reported `Skipped(IgnoreRule)` — exit 0 — not
    /// `Skipped(NotSafelyEditable)` — exit 1. Before this fix, the unplannable-candidate loop
    /// never consulted `ignore_rules` at all, so this case always fell through to
    /// `NotSafelyEditable` regardless of a matching rule.
    #[test]
    fn test_plan_updates_unplannable_candidate_still_honors_ignore_rule() {
        let content = "tokio = \"weird\"\n";
        let versions = cached("tokio", "2.0.0");
        let analysis = test_analysis(
            vec![test_dep(
                "tokio",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );
        let ignore_rules = crate::update::ignore::IgnoreRules::new(
            vec![crate::config::IgnoreRule {
                name: "tokio".to_string(),
                update_types: None,
            }],
            &STUB_FORMATTER,
        );

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &ignore_rules);

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::IgnoreRule,
                ..
            },
            "got {:?}",
            plan.items[0].outcome
        );
    }

    /// Companion to the above: the same unplannable candidate with no matching ignore rule
    /// still reports `NotSafelyEditable`, proving the new `ignore_rules` check above is
    /// additive, not a blanket bypass of the unplannable-candidate reporting.
    #[test]
    fn test_plan_updates_unplannable_candidate_without_ignore_rule_is_not_safely_editable() {
        let content = "tokio = \"weird\"\n";
        let versions = cached("tokio", "2.0.0");
        let analysis = test_analysis(
            vec![test_dep(
                "tokio",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        assert_eq!(plan.items.len(), 1);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::NonLiteralSpan
                )),
                ..
            }
        );
    }

    /// #2312: a version written with character references is skipped under its own reason, with
    /// the decoded current version shown.
    #[test]
    fn test_plan_updates_entity_encoded_literal_names_reason_and_current() {
        let content = "tokio = \"1&#46;0&#46;0\"\n";
        let versions = cached("tokio", "2.0.0");
        let analysis = test_analysis(
            vec![test_dep(
                "tokio",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 22)),
            )],
            versions,
        );

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        assert_eq!(plan.items.len(), 1);
        let item = &plan.items[0];
        assert_matches!(
            item.outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::EntityEncodedLiteral
                )),
                ..
            }
        );
        assert_eq!(item.current.render_text(), "1.0.0");
        assert!(item.reason().contains("character references"));
    }

    /// FR-007 edge case: with no `--config` (empty ignore rules), an `Unknown`-kind update is
    /// still applied — `Unknown` only fails closed *under a matching scoped rule*, never on
    /// its own.
    #[test]
    fn test_plan_updates_fr007_no_config_no_ignore_rules_loaded() {
        let content = "tokio = \"1.0.0\"\n";
        let versions = cached("tokio", "2.0.0");
        let analysis = test_analysis(
            vec![test_dep(
                "tokio",
                "1.0.0",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            )],
            versions,
        );

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        assert_eq!(plan.items.len(), 1);
        assert_matches!(plan.items[0].outcome, Outcome::Applied { .. });
    }

    #[test]
    fn test_is_requested_empty_filter_matches_everything() {
        assert!(is_requested(
            &[],
            deps_core::test_util::package_key("serde").normalized(),
            &STUB_FORMATTER
        ));
        assert!(is_requested(
            &["serde".to_string()],
            deps_core::test_util::package_key("serde").normalized(),
            &STUB_FORMATTER
        ));
        assert!(!is_requested(
            &["tokio".to_string()],
            deps_core::test_util::package_key("serde").normalized(),
            &STUB_FORMATTER
        ));
    }

    #[test]
    fn test_apply_plan_stale_manifest_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "serde = \"1.0.0\"\n").unwrap();

        // Simulates a concurrent edit landing between planning and applying.
        std::fs::write(&path, "serde = \"1.0.1\"\n").unwrap();

        let plan = UpdatePlan {
            items: vec![PlannedUpdateItem {
                name: "serde".to_string(),
                current: CurrentVersion::Resolved(ConcreteVersion::from("1.0.0")),
                outcome: Outcome::Applied {
                    edit: ManifestEdit {
                        range: Range::new(Position::new(0, 9), Position::new(0, 14)),
                        new_text: "1.2.0".to_string(),
                    },
                    target: ConcreteVersion::from("1.2.0"),
                },
                advisory_ids: Vec::new(),
                ignore_rule_overridden: false,
                gossip_excluded_version: None,
                cooldown_fallback: None,
                osv_sibling_match: None,
                release_age_note: None,
                dependency_kind: None,
                lockfile_fix: LockfileFix::default(),
                declared_path: None,
            }],
        };

        let result = apply_plan(
            &plan,
            &path,
            "serde = \"1.0.0\"\n",
            crate::format::DryRun::No,
        );
        assert_matches!(result, Err(ApplyError::StaleManifest { .. }));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "serde = \"1.0.1\"\n"
        );
    }

    #[test]
    fn test_apply_plan_dry_run_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "serde = \"1.0.0\"\n").unwrap();

        let plan = UpdatePlan {
            items: vec![PlannedUpdateItem {
                name: "serde".to_string(),
                current: CurrentVersion::Resolved(ConcreteVersion::from("1.0.0")),
                outcome: Outcome::Applied {
                    edit: ManifestEdit {
                        range: Range::new(Position::new(0, 9), Position::new(0, 14)),
                        new_text: "1.2.0".to_string(),
                    },
                    target: ConcreteVersion::from("1.2.0"),
                },
                advisory_ids: Vec::new(),
                ignore_rule_overridden: false,
                gossip_excluded_version: None,
                cooldown_fallback: None,
                osv_sibling_match: None,
                release_age_note: None,
                dependency_kind: None,
                lockfile_fix: LockfileFix::default(),
                declared_path: None,
            }],
        };

        apply_plan(
            &plan,
            &path,
            "serde = \"1.0.0\"\n",
            crate::format::DryRun::Yes,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "serde = \"1.0.0\"\n"
        );
    }

    #[test]
    fn test_apply_plan_writes_applied_edits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "serde = \"1.0.0\"\n").unwrap();

        let plan = UpdatePlan {
            items: vec![PlannedUpdateItem {
                name: "serde".to_string(),
                current: CurrentVersion::Resolved(ConcreteVersion::from("1.0.0")),
                outcome: Outcome::Applied {
                    edit: ManifestEdit {
                        range: Range::new(Position::new(0, 9), Position::new(0, 14)),
                        new_text: "1.2.0".to_string(),
                    },
                    target: ConcreteVersion::from("1.2.0"),
                },
                advisory_ids: Vec::new(),
                ignore_rule_overridden: false,
                gossip_excluded_version: None,
                cooldown_fallback: None,
                osv_sibling_match: None,
                release_age_note: None,
                dependency_kind: None,
                lockfile_fix: LockfileFix::default(),
                declared_path: None,
            }],
        };

        apply_plan(
            &plan,
            &path,
            "serde = \"1.0.0\"\n",
            crate::format::DryRun::No,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "serde = \"1.2.0\"\n"
        );
    }

    #[test]
    fn test_apply_plan_skipped_items_are_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "serde = \"1.0.0\"\n").unwrap();

        let plan = UpdatePlan {
            items: vec![PlannedUpdateItem {
                name: "serde".to_string(),
                current: CurrentVersion::Resolved(ConcreteVersion::from("1.0.0")),
                outcome: Outcome::Skipped {
                    reason: SkipReason::IgnoreRule,
                    target: Some(ConcreteVersion::from("1.2.0")),
                },
                advisory_ids: Vec::new(),
                ignore_rule_overridden: false,
                gossip_excluded_version: None,
                cooldown_fallback: None,
                osv_sibling_match: None,
                release_age_note: None,
                dependency_kind: None,
                lockfile_fix: LockfileFix::default(),
                declared_path: None,
            }],
        };

        apply_plan(
            &plan,
            &path,
            "serde = \"1.0.0\"\n",
            crate::format::DryRun::No,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "serde = \"1.0.0\"\n"
        );
    }

    // --- dedup_applied_items (previously untested; touched by #1349's `Outcome::Applied`
    // edit-extraction rewrite) ---

    fn applied_item(name: &str, range: Range) -> PlannedUpdateItem {
        PlannedUpdateItem {
            name: name.to_string(),
            current: CurrentVersion::Resolved(ConcreteVersion::from("1.0.0")),
            outcome: Outcome::Applied {
                edit: ManifestEdit {
                    range,
                    new_text: "1.2.0".to_string(),
                },
                target: ConcreteVersion::from("1.2.0"),
            },
            advisory_ids: Vec::new(),
            ignore_rule_overridden: false,
            gossip_excluded_version: None,
            cooldown_fallback: None,
            osv_sibling_match: None,
            release_age_note: None,
            dependency_kind: None,
            lockfile_fix: LockfileFix::default(),
            declared_path: None,
        }
    }

    #[test]
    fn test_dedup_applied_items_keeps_non_overlapping_edits_applied() {
        let mut items = vec![
            applied_item(
                "serde",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            ),
            applied_item(
                "tokio",
                Range::new(Position::new(1, 9), Position::new(1, 14)),
            ),
        ];
        dedup_applied_items(&mut items);
        assert!(
            items
                .iter()
                .all(|i| matches!(i.outcome, Outcome::Applied { .. }))
        );
    }

    /// M2/critic finding this dedup pass exists for: two vulnerable occurrences of one name
    /// (or any other overlap) both reported `Applied` must have the loser demoted to
    /// `Skipped(OverlapsAnotherEdit)` before `apply_plan` runs, not silently write only one.
    #[test]
    fn test_dedup_applied_items_demotes_the_later_overlap() {
        let mut items = vec![
            applied_item(
                "serde",
                Range::new(Position::new(0, 9), Position::new(0, 14)),
            ),
            applied_item(
                "serde",
                Range::new(Position::new(0, 11), Position::new(0, 16)),
            ),
        ];
        dedup_applied_items(&mut items);
        assert_matches!(items[0].outcome, Outcome::Applied { .. });
        assert_matches!(
            items[1].outcome,
            Outcome::Skipped {
                reason: SkipReason::OverlapsAnotherEdit,
                ..
            }
        );
        assert_eq!(
            items[1].target(),
            Some(&ConcreteVersion::from("1.2.0")),
            "a demoted item must keep its target, not silently drop it (#1615)"
        );
    }

    // --- Spec 075 (`deps-cli update` cooldown fallback) ---

    const FALLBACK_FORMATTER: deps_core::test_util::StubFormatter =
        deps_core::test_util::StubFormatter::new().with_manifest_requirement_as_resolved_version();

    /// A formatter with a REAL `compile_bounded_requirement` — `semver::VersionReq`-backed, via the
    /// same `deps_core::lsp_helpers::compile_semver_requirement` deps-cargo/deps-swift use in
    /// production. Fix-cycle item 1/S1: the original test used a synthetic `AtLeastMajor3`
    /// matcher whose behavior happened to be self-consistent with the (wrong)
    /// `fallback_satisfies_requirement` implementation it was meant to catch — impl-critic
    /// proved the bug only surfaced with a real ecosystem comparator. Using the genuine semver
    /// matcher here (rather than adding a `deps-npm`/`deps-cargo` dev-dependency) closes that
    /// gap without a new workspace dependency.
    struct RealSemverFormatter;
    impl deps_core::lsp_helpers::PackageNaming for RealSemverFormatter {}
    impl deps_core::lsp_helpers::PackageRendering for RealSemverFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
    }
    impl deps_core::lsp_helpers::RequirementResolution for RealSemverFormatter {
        fn compile_bounded_requirement(
            &self,
            requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn deps_core::lsp_helpers::RequirementMatcher>> {
            let requirement = requirement.get();
            deps_core::lsp_helpers::compile_semver_requirement(requirement)
        }
    }
    impl deps_core::lsp_helpers::DiagnosticMessages for RealSemverFormatter {}
    impl deps_core::lsp_helpers::DiagnosticPolicy for RealSemverFormatter {}
    impl deps_core::lsp_helpers::SourcePolicy for RealSemverFormatter {}
    impl deps_core::lsp_helpers::OsvNaming for RealSemverFormatter {}
    impl DependencyFormatter for RealSemverFormatter {
        type Dep = TestDep;
    }

    /// Spec 076 FR-022/FR-023 (A1 repro, phase-1 d0), corrected for #1564/#1561: rejects a
    /// fallback whose UNEDITED requirement's own floor (the oldest `available` entry it still
    /// matches) is newer than the fallback — replaces spec 075's isolated
    /// `fallback_satisfies_requirement` unit test (that function is deleted, and with it the Go
    /// `manifest_requirement_is_resolved_version` bypass, FR-022: Go's `ExactMatcher` alone is
    /// sufficient — the bypass's own inversion test lives in `deps-go` as part of T005/SC-020,
    /// since `deps-cli` does not depend on `deps-go`).
    #[test]
    fn test_fallback_edit_excludes_newer_rejects_a1_repro_downgrade() {
        let dep = test_dep(
            "pkg",
            ">=3.0.0",
            Range::new(Position::new(0, 0), Position::new(0, 5)),
        );
        let edit = ManifestEdit {
            range: Range::new(Position::new(0, 0), Position::new(0, 5)),
            new_text: "2.9.0".to_string(),
        };

        // A1 repro: `latest` (3.2.0) already satisfies `>=3.0.0`, so falling back to the older
        // 2.9.0 would be a downgrade relative to what re-resolution already gives — reject at
        // d0, before any re-parse (`never_reparse` must never be consulted).
        let available_with_newer_match: Vec<deps_core::ConcreteVersion> =
            vec!["3.2.0".into(), "2.9.0".into()];
        assert_eq!(
            deps_core::lsp_helpers::fallback_edit_excludes_newer(
                &RealSemverFormatter,
                &never_reparse,
                "pkg = \">=3.0.0\"\n",
                &dep,
                &edit,
                &deps_core::ConcreteVersion::new("2.9.0"),
                &available_with_newer_match,
            ),
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::OriginalResolvesPastFallback
            ),
            "2.9.0 is a downgrade relative to what >=3.0.0 already resolves to (3.2.0) and must \
             never be treated as a usable fallback"
        );
    }

    /// Issue #1564, adapted to spec 076's two-phase guard — and DELIBERATELY corrected, not
    /// carried over verbatim, from #1565's own single-phase `Applied`/`Writable` expectation.
    /// R0 (unedited, "0.22.6", implicit caret) already resolves past the fallback (0.22.7) just
    /// as freely as it resolves past the cooldown-blocked `latest` (0.22.8) — #1565's
    /// floor-comparison fix (d0 here) correctly does NOT reject this alone, since the
    /// requirement's own floor (0.22.6) is not newer than the fallback. But spec 076 adds a
    /// SECOND phase (d1) #1565 never had: the WRITTEN edit ("0.22.7", also an implicit caret)
    /// auto-follows forward into the fresh 0.22.8, which is exactly spec 076's S1 anti-
    /// auto-follow protection this guard exists to add. So unlike #1565's own repro, this must
    /// resolve `Rejected(EditedAdmitsNewer)`, not `Writable` — d0 passing does not mean the edit
    /// is safe to write once the two-phase guard also checks what the WRITTEN text re-admits.
    #[test]
    fn test_fallback_edit_excludes_newer_rejects_auto_follow_after_d0_passes_1564() {
        let dep = test_dep(
            "pkg",
            "0.22.6",
            Range::new(Position::new(0, 7), Position::new(0, 13)),
        );
        let edit = ManifestEdit {
            range: Range::new(Position::new(0, 7), Position::new(0, 13)),
            new_text: "0.22.7".to_string(),
        };
        let available: Vec<deps_core::ConcreteVersion> =
            vec!["0.22.8".into(), "0.22.7".into(), "0.22.6".into()];
        let reparse = reparse_quoted_deps(vec![("pkg", Position::new(0, 7))]);

        let verdict = deps_core::lsp_helpers::fallback_edit_excludes_newer(
            &RealSemverFormatter,
            &reparse,
            "pkg = \"0.22.6\"\n",
            &dep,
            &edit,
            &deps_core::ConcreteVersion::new("0.22.7"),
            &available,
        );
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::EditedAdmitsNewer
            ),
            "d0 passes (0.22.6's own floor is not newer than 0.22.7), but the written 0.22.7 \
             caret still auto-follows into the fresh 0.22.8 — d1 must reject: {verdict:?}"
        );
    }

    /// [`RealSemverFormatter`] plus the npm/Deno-style exact-pin rendering hook (#1892).
    struct ExactPinSemverFormatter;
    impl deps_core::lsp_helpers::PackageNaming for ExactPinSemverFormatter {}
    impl deps_core::lsp_helpers::PackageRendering for ExactPinSemverFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn format_version_exact_pin(&self, v: &deps_core::ConcreteVersion) -> Option<String> {
            Some(format!("={v}"))
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
    }
    impl deps_core::lsp_helpers::RequirementResolution for ExactPinSemverFormatter {
        fn compile_bounded_requirement(
            &self,
            requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn deps_core::lsp_helpers::RequirementMatcher>> {
            deps_core::lsp_helpers::compile_semver_requirement(requirement.get())
        }
    }
    impl deps_core::lsp_helpers::DiagnosticMessages for ExactPinSemverFormatter {}
    impl deps_core::lsp_helpers::DiagnosticPolicy for ExactPinSemverFormatter {}
    impl deps_core::lsp_helpers::SourcePolicy for ExactPinSemverFormatter {}
    impl deps_core::lsp_helpers::OsvNaming for ExactPinSemverFormatter {}
    impl DependencyFormatter for ExactPinSemverFormatter {
        type Dep = TestDep;
    }

    /// npm-style partial-precision plain rewrite, floor-safe rendering for fix targets.
    struct PartialSemverFormatter;
    impl deps_core::lsp_helpers::PackageNaming for PartialSemverFormatter {}
    impl deps_core::lsp_helpers::PackageRendering for PartialSemverFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn format_version_replacing(
            &self,
            v: &deps_core::ConcreteVersion,
            _: RecognisedRequirement<'_>,
        ) -> String {
            v.as_str().split('.').next().unwrap_or_default().to_owned()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
    }
    impl deps_core::lsp_helpers::RequirementResolution for PartialSemverFormatter {
        fn compile_bounded_requirement(
            &self,
            requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn deps_core::lsp_helpers::RequirementMatcher>> {
            deps_core::lsp_helpers::compile_semver_requirement(requirement.get())
        }
    }
    impl deps_core::lsp_helpers::DiagnosticMessages for PartialSemverFormatter {}
    impl deps_core::lsp_helpers::DiagnosticPolicy for PartialSemverFormatter {}
    impl deps_core::lsp_helpers::SourcePolicy for PartialSemverFormatter {}
    impl deps_core::lsp_helpers::OsvNaming for PartialSemverFormatter {}
    impl DependencyFormatter for PartialSemverFormatter {
        type Dep = TestDep;

        fn format_version_replacing_floor_for(
            &self,
            _dep: &TestDep,
            v: &deps_core::ConcreteVersion,
            _current: RecognisedRequirement<'_>,
        ) -> String {
            v.to_string()
        }
    }

    #[test]
    fn test_writable_fallback_edit_never_lowers_floor_with_partial_rendering() {
        let range = Range::new(Position::new(0, 7), Position::new(0, 8));
        let dep = test_dep("pkg", "5", range);
        let partial_candidate = ManifestEdit {
            range,
            new_text: "6".to_string(),
        };
        let available: Vec<deps_core::ConcreteVersion> = vec![
            "7.0.0".into(),
            "6.2.1".into(),
            "6.1.0".into(),
            "5.0.0".into(),
        ];
        let reparse = reparse_quoted_deps(vec![("pkg", Position::new(0, 7))]);
        let edit = writable_edit_via_document(
            PartialSemverFormatter,
            &reparse,
            "pkg = \"5\"\n",
            dep,
            &partial_candidate,
            &deps_core::ConcreteVersion::new("6.2.1"),
            &available,
        )
        .expect("floor-safe fallback is writable");
        assert_eq!(edit.new_text, "6.2.1");
    }

    /// An exact-pin hook that still admits the withheld newer version (a tilde range).
    struct LeakyPinSemverFormatter;
    impl deps_core::lsp_helpers::PackageNaming for LeakyPinSemverFormatter {}
    impl deps_core::lsp_helpers::PackageRendering for LeakyPinSemverFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn format_version_exact_pin(&self, v: &deps_core::ConcreteVersion) -> Option<String> {
            Some(format!("~{v}"))
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
    }
    impl deps_core::lsp_helpers::RequirementResolution for LeakyPinSemverFormatter {
        fn compile_bounded_requirement(
            &self,
            requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn deps_core::lsp_helpers::RequirementMatcher>> {
            deps_core::lsp_helpers::compile_semver_requirement(requirement.get())
        }
    }
    impl deps_core::lsp_helpers::DiagnosticMessages for LeakyPinSemverFormatter {}
    impl deps_core::lsp_helpers::DiagnosticPolicy for LeakyPinSemverFormatter {}
    impl deps_core::lsp_helpers::SourcePolicy for LeakyPinSemverFormatter {}
    impl deps_core::lsp_helpers::OsvNaming for LeakyPinSemverFormatter {}
    impl DependencyFormatter for LeakyPinSemverFormatter {
        type Dep = TestDep;
    }

    #[test]
    fn test_writable_fallback_edit_retry_that_still_admits_newer_is_not_written_1892() {
        assert_eq!(writable_edit_for(LeakyPinSemverFormatter), None);
    }

    /// [`writable_fallback_edit`] over `dep`, bound to `formatter` through a stub document (the
    /// bound dependency is only valid inside the visitor).
    fn writable_edit_via_document<F: DependencyFormatter<Dep = TestDep>>(
        formatter: F,
        reparse: &dyn ManifestReparse,
        content: &str,
        dep: TestDep,
        candidate: &ManifestEdit,
        target: &ConcreteVersion,
        available: &[ConcreteVersion],
    ) -> Option<ManifestEdit> {
        let document = stub_document_with(
            TestParseResult {
                deps: vec![dep],
                uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
            },
            formatter,
            EcosystemId::Cargo,
        );
        let mut edit = None;
        document.for_each_formatted_dependency(&mut |bound| {
            edit = writable_fallback_edit(
                reparse,
                content,
                bound,
                candidate,
                target,
                available,
                &deps_core::test_util::package_key("pkg"),
            );
        });
        edit
    }

    fn writable_edit_for<F: DependencyFormatter<Dep = TestDep>>(
        formatter: F,
    ) -> Option<ManifestEdit> {
        let range = Range::new(Position::new(0, 7), Position::new(0, 14));
        let dep = test_dep("pkg", "^0.21.0", range);
        let candidate = ManifestEdit {
            range,
            new_text: "^0.22.7".to_string(),
        };
        let available: Vec<deps_core::ConcreteVersion> = vec![
            "0.22.8".into(),
            "0.22.7".into(),
            "0.22.6".into(),
            "0.21.0".into(),
        ];
        let reparse = reparse_quoted_deps(vec![("pkg", Position::new(0, 7))]);
        writable_edit_via_document(
            formatter,
            &reparse,
            "pkg = \"^0.21.0\"\n",
            dep,
            &candidate,
            &deps_core::ConcreteVersion::new("0.22.7"),
            &available,
        )
    }

    #[test]
    fn test_writable_fallback_edit_retries_caret_as_exact_pin_1892() {
        let edit = writable_edit_for(ExactPinSemverFormatter).expect("exact-pin retry is writable");
        assert_eq!(edit.new_text, "=0.22.7");
    }

    #[test]
    fn test_writable_fallback_edit_without_exact_pin_hook_stays_rejected_1892() {
        assert_eq!(writable_edit_for(RealSemverFormatter), None);
    }

    /// Issue #1561 repro (CWE-1284), adapted: the declared exact pin (`=1.5.0`) is absent from
    /// `available` (unpublished/yanked/filtered) — the requirement's own floor (d0) cannot be
    /// evidenced by any listed entry, so this must fail closed rather than vacuously accept the
    /// fallback (1.4.0, strictly older than the declared pin).
    #[test]
    fn test_fallback_edit_excludes_newer_fails_closed_on_unlisted_pin_1561() {
        let dep = test_dep(
            "pkg",
            "=1.5.0",
            Range::new(Position::new(0, 7), Position::new(0, 14)),
        );
        let edit = ManifestEdit {
            range: Range::new(Position::new(0, 7), Position::new(0, 14)),
            new_text: "1.4.0".to_string(),
        };
        // 1.5.0 (the declared pin) is not listed — unpublished/yanked/filtered.
        let available: Vec<deps_core::ConcreteVersion> =
            vec!["2.0.0".into(), "1.4.0".into(), "1.0.0".into()];

        let verdict = deps_core::lsp_helpers::fallback_edit_excludes_newer(
            &RealSemverFormatter,
            &never_reparse,
            "pkg = \"=1.5.0\"\n",
            &dep,
            &edit,
            &deps_core::ConcreteVersion::new("1.4.0"),
            &available,
        );
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::OriginalResolvesPastFallback
            ),
            "the declared pin 1.5.0 is unlisted; nothing evidences that 1.4.0 is not a \
             downgrade below it, so this must fail closed: {verdict:?}"
        );
    }

    /// Issue #1561, second cause: the FALLBACK itself is absent from `available` (a stale
    /// `CooldownFallback` computed against a version list that has since changed) — distinct
    /// from the declared-pin-unlisted case above, which is why `fallback_edit_excludes_newer`
    /// reports it as its own `FallbackUnlisted` variant.
    #[test]
    fn test_fallback_edit_excludes_newer_fails_closed_on_unlisted_fallback() {
        let dep = test_dep(
            "pkg",
            "0.22.6",
            Range::new(Position::new(0, 7), Position::new(0, 13)),
        );
        let edit = ManifestEdit {
            range: Range::new(Position::new(0, 7), Position::new(0, 13)),
            new_text: "0.22.7".to_string(),
        };
        // 0.22.7 (the fallback) is not listed at all.
        let available: Vec<deps_core::ConcreteVersion> = vec!["0.22.8".into(), "0.22.6".into()];

        let verdict = deps_core::lsp_helpers::fallback_edit_excludes_newer(
            &RealSemverFormatter,
            &never_reparse,
            "pkg = \"0.22.6\"\n",
            &dep,
            &edit,
            &deps_core::ConcreteVersion::new("0.22.7"),
            &available,
        );
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::FallbackUnlisted
            ),
            "got: {verdict:?}"
        );
    }

    /// One dependency, cooldown-blocked by the local heuristic, with a stored fallback
    /// candidate — shared setup for the SC-005/SC-006 fallback-selection tests below.
    ///
    /// Spec 076: the declared requirement is an exact pin (`=1.0.0`) and `latest` is a MAJOR
    /// version bump (`2.0.0`) — outside the caret range a bare-rendered fallback edit (e.g.
    /// `"1.1.0"` compiling to `^1.1.0`) would admit, so the two-phase guard's phase 1/2 checks
    /// pass for any test using this fixture that actually reaches `fallback_edit_excludes_newer`
    /// (most of the tests below do not: their fallback view's own OSV/structural rejection, or
    /// the ignore-rule short-circuit inside `resolve_latest_only`, resolves the occurrence before the
    /// guard is ever consulted — see each test's own doc for which case it is).
    fn fallback_scenario_analysis(
        fallback_version: &str,
    ) -> (
        ManifestAnalysis,
        deps_core::FreshnessSettings,
        deps_core::PublishTime,
    ) {
        fallback_scenario_analysis_with(
            fallback_version,
            FALLBACK_FORMATTER.for_dependency::<TestDep>(),
        )
    }

    /// [`fallback_scenario_analysis`] whose document is bound to `formatter`, which must be the
    /// formatter the test also hands to [`plan_updates`].
    fn fallback_scenario_analysis_with<F: DependencyFormatter<Dep = TestDep>>(
        fallback_version: &str,
        formatter: F,
    ) -> (
        ManifestAnalysis,
        deps_core::FreshnessSettings,
        deps_core::PublishTime,
    ) {
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_900); // 100s old, within cooldown
        let mut versions = cached("pkg", "2.0.0");
        versions.insert(
            NormalizedName::for_test("pkg"),
            // `available` must list both the exact-pin R0's own floor ("1.0.0") and the
            // fallback candidate itself, or `fallback_edit_excludes_newer`'s fail-closed
            // `FallbackUnlisted`/floor checks reject before ever reaching a test's own
            // scenario under test — `latest_only`'s single-element `[latest]` list isn't
            // enough once that guard's two-phase, position-based checks are in play.
            PackageVersions::new(
                deps_core::ConcreteVersion::new("2.0.0"),
                std::sync::Arc::from(vec![
                    deps_core::ConcreteVersion::new("2.0.0"),
                    deps_core::ConcreteVersion::new("1.1.0"),
                    deps_core::ConcreteVersion::new("1.0.0"),
                ]),
            )
            .with_published_at(published_at)
            .with_cooldown_fallback(deps_core::lsp_helpers::CooldownFallback::new(
                fallback_version.into(),
                deps_core::PublishTime::from_unix_secs(1_000),
            )),
        );
        let analysis = test_analysis_with(
            vec![test_dep(
                "pkg",
                "=1.0.0",
                // 6-char span ("=1.0.0"), matching the exact-pin requirement text — a test using
                // this fixture's fallback view as `Planned` (not short-circuited by its own OSV
                // status) needs `content`'s literal span to match, or `collect_update_candidates`
                // marks it `Unplannable(NonLiteralSpan)` before the guard is ever reached.
                Range::new(Position::new(0, 7), Position::new(0, 13)),
            )],
            versions,
            formatter,
        );
        let freshness = deps_core::FreshnessSettings::Enabled {
            cooldown: deps_core::CooldownWindow::from_secs(1_000),
        };
        (analysis, freshness, now)
    }

    /// Like [`fallback_scenario_analysis`], but with a caller-controlled declared requirement
    /// and full `available` list — needed to exercise [`RealSemverFormatter`]'s real
    /// `compile_bounded_requirement` guard (fix-cycle item 1/S1, tester Gap C) end to end through
    /// [`plan_updates`]/`resolve_occurrence`, not just the isolated helper.
    fn real_semver_scenario(
        req: &str,
        available: &[&str],
        fallback_version: &str,
    ) -> (
        ManifestAnalysis,
        deps_core::FreshnessSettings,
        deps_core::PublishTime,
    ) {
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_900); // 100s old, within cooldown
        let latest = available.first().copied().expect("at least one version");
        let available_arc: std::sync::Arc<[deps_core::ConcreteVersion]> =
            available.iter().map(|v| (*v).into()).collect();
        let mut versions = HashMap::new();
        versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::new(latest.into(), available_arc)
                .with_published_at(published_at)
                .with_cooldown_fallback(deps_core::lsp_helpers::CooldownFallback::new(
                    fallback_version.into(),
                    deps_core::PublishTime::from_unix_secs(1_000),
                )),
        );
        let end = 7 + u32::try_from(req.len()).expect("short test literal");
        let analysis = test_analysis_with(
            vec![test_dep(
                "pkg",
                req,
                Range::new(Position::new(0, 7), Position::new(0, end)),
            )],
            versions,
            RealSemverFormatter,
        );
        let freshness = deps_core::FreshnessSettings::Enabled {
            cooldown: deps_core::CooldownWindow::from_secs(1_000),
        };
        (analysis, freshness, now)
    }

    /// Spec 076 T006/FR-027 (verification candidate named by spec §10/tasks.md): under spec
    /// 075's guard this asserted `Applied`, because that guard only ever compiled the declared
    /// `=1.0.0` text itself, never the WRITTEN edit. Spec 076's two-phase guard re-parses the
    /// actual edit: `RealSemverFormatter`'s default rendering writes the fallback BARE
    /// (`"1.1.0"`), which Cargo-like semver compiles as a caret range `^1.1.0` — and that range
    /// still admits the fresh `1.2.0` it exists to exclude. d1 (`EditedAdmitsNewer`) now
    /// correctly rejects it — the documented, out-of-scope common-case fail-closed outcome for
    /// an auto-following ecosystem (spec 076 §1), not a regression. `1.0.0` (the exact pin's
    /// own value) must be listed for d0's fix-cycle floor-comparison scan to find it and let
    /// phase 1 pass, so this test actually reaches d1.
    #[test]
    fn test_plan_updates_real_semver_formatter_rejects_in_range_caret_admission() {
        let content = "pkg = \"=1.0.0\"\n";
        let (analysis, freshness, now) =
            real_semver_scenario("=1.0.0", &["1.2.0", "1.1.0", "1.0.0"], "1.1.0");
        let reparse = reparse_quoted_deps(vec![("pkg", Position::new(0, 7))]);

        let plan = plan_updates(
            &analysis,
            content,
            &reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );

        // Fix-cycle M3 (impl-critic): `Skipped(WithinFreshnessCooldown)` alone doesn't
        // distinguish `EditedAdmitsNewer` from `ReparseFailed`/`OccurrenceNotUnique` — pin the
        // exact rejection variant directly.
        let dep = test_dep(
            "pkg",
            "=1.0.0",
            Range::new(Position::new(0, 7), Position::new(0, 13)),
        );
        let candidate = ManifestEdit {
            range: Range::new(Position::new(0, 7), Position::new(0, 13)),
            new_text: "1.1.0".to_string(),
        };
        let verdict = deps_core::lsp_helpers::fallback_edit_excludes_newer(
            &RealSemverFormatter,
            &reparse,
            content,
            &dep,
            &candidate,
            &deps_core::ConcreteVersion::new("1.1.0"),
            &[
                deps_core::ConcreteVersion::new("1.2.0"),
                deps_core::ConcreteVersion::new("1.1.0"),
                deps_core::ConcreteVersion::new("1.0.0"),
            ],
        );
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::EditedAdmitsNewer
            )
        );
    }

    /// Spec 075 SC-004/FR-003 (A1 repro), end to end (tester Gap C): `resolve_occurrence`'s own
    /// `dep`/`req`/`fb.target` extraction (not just the isolated `fallback_satisfies_requirement`
    /// helper) must reject a fallback that is a downgrade relative to a real `>=3.0.0`
    /// requirement `latest` (3.2.0) already resolves past.
    #[test]
    fn test_plan_updates_real_semver_formatter_rejects_a1_repro_end_to_end() {
        let content = "pkg = \">=3.0.0\"\n";
        let (analysis, freshness, now) =
            real_semver_scenario(">=3.0.0", &["3.2.0", "2.9.0"], "2.9.0");

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert!(plan.items[0].cooldown_fallback.is_none());
    }

    /// Issue #1564, end to end (crates.io `bevy_brp_mcp`-shaped repro), corrected per T006/S1
    /// for spec 076: a three-version, live-registry-shaped fixture — `0.22.8` (newest,
    /// cooldown-blocked, would be `latest`), `0.22.7` (cleared, the stored fallback), `0.22.6`
    /// (declared/locked) — under a bare (implicit-caret) Cargo-style requirement.
    ///
    /// #1565 (shipped, spec-075-only scope) fixed d0 (the check against the UNEDITED
    /// requirement) to stop over-rejecting this shape and expected `Applied(0.22.7)`. Spec
    /// 076's independent, ADDITIONAL d1 check (against the WRITTEN edit, which #1565 never had
    /// since spec 075 had no re-parse mechanism at all) still correctly rejects it: writing the
    /// fallback bare renders `^0.22.7`, which — exactly like `^0.22.6` — still admits the
    /// fresh, cooldown-blocked `0.22.8`. This is spec 076 §1's documented, user-decided
    /// (OQ-C) common-case fail-closed outcome for an auto-following ecosystem, not a
    /// regression of #1565 — see this fix cycle's handoff for the full architectural note.
    #[test]
    fn test_plan_updates_real_semver_formatter_rejects_permissive_range_1564() {
        let content = "pkg = \"0.22.6\"\n";
        let (analysis, freshness, now) =
            real_semver_scenario("0.22.6", &["0.22.8", "0.22.7", "0.22.6"], "0.22.7");
        let reparse = reparse_quoted_deps(vec![("pkg", Position::new(0, 7))]);

        let plan = plan_updates(
            &analysis,
            content,
            &reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert!(plan.items[0].cooldown_fallback.is_none());
    }

    /// Issue #1561, end to end (CWE-1284): the declared exact pin (`=1.5.0`) is absent from the
    /// registry's version list (unpublished/yanked/filtered) and the fallback (`1.4.0`) is
    /// strictly older than it — must never be applied, regardless of how the fallback view
    /// itself classifies the occurrence. Rejected at d0 (`OriginalResolvesPastFallback`),
    /// before re-parse is ever consulted.
    #[test]
    fn test_plan_updates_fails_closed_on_unlisted_pin_downgrade_1561() {
        let content = "pkg = \"=1.5.0\"\n";
        let (analysis, freshness, now) =
            real_semver_scenario("=1.5.0", &["2.0.0", "1.4.0", "1.0.0"], "1.4.0");

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "1.4.0 is a downgrade below the unlisted declared pin 1.5.0 and must never be \
             applied: {:?}",
            plan.items[0]
        );
        assert_eq!(
            plan.items[0].target(),
            Some(&ConcreteVersion::from("2.0.0")),
            "the rejected fallback must never leak into the reported target either"
        );
        assert!(plan.items[0].cooldown_fallback.is_none());
    }

    /// Spec 075 SC-005/FR-012 (OQ3): a flagged latest with an independently Verified fallback
    /// candidate resolves to `Applied(fallback)`, keeping the flagged-latest attribution
    /// (advisory ids) in the same row.
    ///
    /// Issue #1561 item 1: `fallback_status` is populated alongside `latest_status` here (both,
    /// not just one) — a bare `None` for `fallback_status` while `latest_status` is `Some` now
    /// fails the fallback candidate closed to `Unverified` rather than silently bypassing OSV
    /// verification, so a test genuinely claiming an "independently Verified" fallback must set
    /// up that verification explicitly.
    #[test]
    fn test_plan_updates_flagged_latest_with_verified_fallback_applies_fallback() {
        use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};

        let content = "pkg = \"=1.0.0\"\n";
        let (mut analysis, freshness, now) =
            fallback_scenario_analysis_with("1.1.0", RealSemverFormatter);
        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            deps_core::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("2.0.0"),
                advisory_ids: Capped::new(vec![deps_core::test_util::osv_id("GHSA-xxxx")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: Some(deps_core::osv::MatchedTags::new(
                    ConcreteVersion::new("v4.9.0"),
                    vec![],
                )),
            },
        );
        analysis.latest_status = Some(latest_status);
        // Issue #1561 item 1: `latest_status` is populated, so `fallback_status` must be too —
        // a bare `None` now fails the fallback closed to `Unverified` (defense-in-depth).
        let mut fallback_status = LatestStatusMap::new();
        fallback_status.insert(
            deps_core::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("1.1.0"),
            },
        );
        analysis.fallback_status = Some(fallback_status);
        // Spec 076: reaching `Applied` needs a real `compile_bounded_requirement` (the Go-bypass
        // `FALLBACK_FORMATTER` no longer short-circuits the guard, FR-022) and a working
        // re-parse (FR-024).
        let reparse = reparse_quoted_deps(vec![("pkg", Position::new(0, 7))]);

        let plan = plan_updates(
            &analysis,
            content,
            &reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Applied { .. },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            plan.items[0].target(),
            Some(&ConcreteVersion::from("1.1.0"))
        );
        assert!(
            !plan.items[0].advisory_ids.is_empty(),
            "the flagged-latest attribution must be retained: {:?}",
            plan.items[0]
        );
        assert_eq!(
            plan.items[0].cooldown_fallback,
            Some(CooldownFallbackNote::AppliedInsteadOf(
                "2.0.0".into(),
                FallbackHold::Freshness
            ))
        );
        assert_eq!(
            plan.items[0]
                .osv_sibling_match
                .as_ref()
                .map(ToString::to_string),
            Some("matched tag v4.9.0".to_string()),
            "row 7 must name the sibling tags of the flagged latest it bypassed"
        );
    }

    /// Issue #1561 item 1: `latest_status` is populated (OSV verification is in effect for
    /// this run) but `fallback_status` was never set — a caller bug distinct from an
    /// intentionally offline/no-OSV run. The fallback candidate must fail closed to
    /// `Unverified` (never written) rather than silently bypassing OSV verification as
    /// `NotApplicable` ("no check needed") the way a bare `None` for BOTH fields does.
    #[test]
    fn test_plan_updates_latest_status_without_fallback_status_treats_fallback_as_unverified() {
        use deps_core::osv::{LatestStatusMap, UpgradeStatus};

        let content = "pkg = \"1.0.0\"\n";
        let (mut analysis, freshness, now) = fallback_scenario_analysis("1.1.0");
        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            deps_core::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("1.2.0"),
            },
        );
        analysis.latest_status = Some(latest_status);
        // `analysis.fallback_status` deliberately left `None`.

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::LatestUnverified
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
    }

    /// Issue #1561 item 2: `resolve_occurrence`'s `fb.target != fallback.version` guard
    /// (update/mod.rs's `'occurrence` block). Simulates the divergence it defends against — a
    /// stale/inconsistent precomputed `analysis.cooldown_fallback_view` (`latest` = `1.9.0`)
    /// disagreeing with `cached_versions`' own stored `CooldownFallback` (`1.1.0`) that
    /// `cooldown_disposition` independently picks inside `resolve_occurrence` — and confirms
    /// the divergence falls through to the same fail-closed handling as "fallback absent",
    /// never silently writing either version.
    #[test]
    fn test_plan_updates_fb_target_fallback_version_divergence_fails_closed() {
        let content = "pkg = \"=1.0.0\"\n";
        let (mut analysis, freshness, now) = fallback_scenario_analysis("1.1.0");

        let mut divergent_view = HashMap::new();
        divergent_view.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.9.0"),
        );
        analysis.cooldown_fallback_view = Some(divergent_view.into());

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "a divergence between the fallback view's own planned target (1.9.0) and \
             `cooldown_disposition`'s independently computed pick (1.1.0) must never be \
             silently written: {:?}",
            plan.items[0]
        );
        assert_eq!(
            plan.items[0].target(),
            Some(&ConcreteVersion::from("2.0.0")),
            "must fall back to the real (unmodified) latest, never either divergent fallback \
             value"
        );
        assert!(plan.items[0].cooldown_fallback.is_none());
    }

    /// Spec 075 SC-006/FR-011 (OQ5'): the fallback candidate is itself OSV-`Flagged` — exit 1,
    /// naming the blocked fallback version, never a silent cooldown skip.
    #[test]
    fn test_plan_updates_flagged_fallback_blocks_and_exits_nonzero() {
        use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};

        let content = "pkg = \"=1.0.0\"\n";
        let (mut analysis, freshness, now) = fallback_scenario_analysis("1.1.0");
        let mut fallback_status = LatestStatusMap::new();
        fallback_status.insert(
            deps_core::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.1.0"),
                advisory_ids: Capped::new(vec![deps_core::test_util::osv_id("GHSA-yyyy")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: Some(deps_core::osv::MatchedTags::new(
                    ConcreteVersion::new("v4.9.0"),
                    vec![],
                )),
            },
        );
        analysis.fallback_status = Some(fallback_status);

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::LatestFlaggedByOsv
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            plan.items[0].target(),
            Some(&ConcreteVersion::from("1.1.0")),
            "must name the blocked fallback version, not latest"
        );
        assert!(!plan.items[0].advisory_ids.is_empty());
        assert_eq!(
            plan.items[0].cooldown_fallback,
            Some(CooldownFallbackNote::Blocked {
                version: "1.1.0".into()
            })
        );
        assert_eq!(
            plan.items[0]
                .osv_sibling_match
                .as_ref()
                .map(ToString::to_string),
            Some("matched tag v4.9.0".to_string()),
            "row 10 must name the sibling tags of the blocked fallback"
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION
        );
    }

    /// Spec 075 SC-006/FR-011 (OQ5'): the fallback candidate is `Unverified` (never checked) —
    /// exit 1 for parity with the `Flagged` case, not a silent exit-0 skip.
    #[test]
    fn test_plan_updates_unverified_fallback_blocks_and_exits_nonzero() {
        use deps_core::osv::LatestStatusMap;

        let content = "pkg = \"=1.0.0\"\n";
        let (mut analysis, freshness, now) = fallback_scenario_analysis("1.1.0");
        // Present but empty: OSV checking is on, but this fallback was never verified.
        analysis.fallback_status = Some(LatestStatusMap::new());

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::LatestUnverified
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            plan.items[0].target(),
            Some(&ConcreteVersion::from("1.1.0"))
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION
        );
    }

    /// Tester Gap A / decision-table row 8: both `latest` AND the fallback are OSV-blocked
    /// simultaneously — defers entirely to `latest`'s own attribution (via `resolve_from_latest`),
    /// exit 1, never demoted, regardless of why the fallback also failed.
    #[test]
    fn test_plan_updates_both_latest_and_fallback_osv_blocked_defers_to_latest() {
        use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};

        let content = "pkg = \"=1.0.0\"\n";
        let (mut analysis, freshness, now) = fallback_scenario_analysis("1.1.0");
        let flagged = |version: &str| {
            let mut status = LatestStatusMap::new();
            status.insert(
                deps_core::test_util::vuln_key("pkg"),
                UpgradeStatus::CandidateVulnerable {
                    version: deps_core::ConcreteVersion::new(version),
                    advisory_ids: Capped::new(vec![deps_core::test_util::osv_id("GHSA-x")], 1),
                    worst_severity: Some(VulnSeverity::High),
                    via_sibling_tags: None,
                },
            );
            status
        };
        analysis.latest_status = Some(flagged("2.0.0"));
        analysis.fallback_status = Some(flagged("1.1.0"));

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::LatestFlaggedByOsv
                )),
                ..
            },
            "got: {:?}",
            plan.items[0].outcome
        );
        assert!(
            plan.items[0].cooldown_fallback.is_none(),
            "row 8 defers entirely to latest's own attribution, no fallback note"
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION
        );
    }

    /// Tester Gap B / decision-table row 11: the fallback is blocked by a non-OSV structural
    /// reason (an unsafe version string) — a routine cooldown skip, exit clean, never
    /// `NotSafelyEditable`.
    #[test]
    fn test_plan_updates_fallback_blocked_by_non_osv_reason_is_cooldown_skip() {
        let content = "pkg = \"=1.0.0\"\n";
        // A space is outside `is_safe_version_string`'s allowlist, so the fallback view
        // resolves this occurrence to `Unplannable(UnsafeLatestVersion)`.
        let (analysis, freshness, now) = fallback_scenario_analysis("1.1.0 unsafe");

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "a fallback blocked by a non-OSV structural reason is a routine cooldown skip, not \
             an exit-1 safety refusal: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_CLEAN
        );
    }

    /// Fix-cycle item 3/S3 (impl-critic repro E): row 7 (a flagged latest with a clean
    /// fallback) must still honor `[update].ignore` — previously it wrote `Applied(fb.edit)`
    /// unconditionally, bypassing the rule the identical row-9 case already respected.
    ///
    /// Fix-cycle S1 (impl-critic, significant): this MUST reach `requirement_ok = true` (the
    /// guard's `Writable` verdict) so the ignore-rule check inside that branch is the thing
    /// actually under test — `RealSemverFormatter` + a working `reparse_quoted_deps` and a
    /// `content` literal matching the exact-pin requirement text are required for that; using
    /// `FALLBACK_FORMATTER`/`never_reparse` (a0-uncompilable) made this test pass through
    /// `resolve_latest_only`'s OWN, unrelated ignore-rule check instead, leaving the actual row-7
    /// branch with zero coverage (proven by mutation: removing the ignore-rule check inside
    /// `requirement_ok` still passed 318/318 deps-cli tests before this fix).
    #[tokio::test]
    async fn test_plan_updates_row7_honors_ignore_rule_instead_of_applying() {
        use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};

        let content = "pkg = \"=1.0.0\"\n";
        let (mut analysis, freshness, now) =
            fallback_scenario_analysis_with("1.1.0", RealSemverFormatter);
        let mut latest_status = LatestStatusMap::new();
        latest_status.insert(
            deps_core::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("2.0.0"),
                advisory_ids: Capped::new(vec![deps_core::test_util::osv_id("GHSA-x")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: None,
            },
        );
        analysis.latest_status = Some(latest_status);
        let ignore_pkg = IgnoreRules::new(
            vec![crate::config::IgnoreRule {
                name: "pkg".to_string(),
                update_types: None,
            }],
            &RealSemverFormatter,
        );
        let reparse = reparse_quoted_deps(vec![("pkg", Position::new(0, 7))]);

        let plan = plan_updates(
            &analysis,
            content,
            &reparse,
            &[],
            &ignore_pkg,
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::IgnoreRule,
                ..
            },
            "an ignored package's row-7 fallback must not be applied: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_CLEAN
        );
    }

    /// Fix-cycle S1 follow-up (row-9 counterpart, impl-critic recommendation): the identical
    /// ignore-rule check inside `requirement_ok`, but for an UNFLAGGED latest (row 9's ordinary
    /// cooldown-fallback substitution, not row 7's flagged-latest variant) — proves the
    /// ignore-rule branch is covered regardless of which row reaches it.
    #[tokio::test]
    async fn test_plan_updates_row9_honors_ignore_rule_instead_of_applying() {
        let content = "pkg = \"=1.0.0\"\n";
        let (analysis, freshness, now) =
            fallback_scenario_analysis_with("1.1.0", RealSemverFormatter);
        let ignore_pkg = IgnoreRules::new(
            vec![crate::config::IgnoreRule {
                name: "pkg".to_string(),
                update_types: None,
            }],
            &RealSemverFormatter,
        );
        let reparse = reparse_quoted_deps(vec![("pkg", Position::new(0, 7))]);

        let plan = plan_updates(
            &analysis,
            content,
            &reparse,
            &[],
            &ignore_pkg,
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::IgnoreRule,
                ..
            },
            "an ignored package's row-9 fallback must not be applied: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_CLEAN
        );
    }

    /// Fix-cycle item 4/S4 (impl-critic repro F): row 10 (an OSV-blocked fallback) must still
    /// honor `[update].ignore` — previously an ignored package's blocked fallback exited 1
    /// regardless of the rule, unlike row 8's identical `resolve_from_latest` handling.
    #[test]
    fn test_plan_updates_row10_honors_ignore_rule_instead_of_exiting_nonzero() {
        use deps_core::osv::{Capped, LatestStatusMap, UpgradeStatus, VulnSeverity};

        let content = "pkg = \"=1.0.0\"\n";
        let (mut analysis, freshness, now) = fallback_scenario_analysis("1.1.0");
        let mut fallback_status = LatestStatusMap::new();
        fallback_status.insert(
            deps_core::test_util::vuln_key("pkg"),
            UpgradeStatus::CandidateVulnerable {
                version: ConcreteVersion::new("1.1.0"),
                advisory_ids: Capped::new(vec![deps_core::test_util::osv_id("GHSA-x")], 1),
                worst_severity: Some(VulnSeverity::High),
                via_sibling_tags: None,
            },
        );
        analysis.fallback_status = Some(fallback_status);
        let ignore_pkg = IgnoreRules::new(
            vec![crate::config::IgnoreRule {
                name: "pkg".to_string(),
                update_types: None,
            }],
            &FALLBACK_FORMATTER,
        );

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &ignore_pkg,
            freshness,
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::IgnoreRule,
                ..
            },
            "an ignored package's row-10 blocked fallback must exit clean, not policy-violation: {:?}",
            plan.items[0].outcome
        );
        assert_eq!(
            plan.items[0].target(),
            None,
            "the ignore-rule skip of an OSV-blocked fallback has no concrete target"
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_CLEAN
        );
    }

    /// #1873: `analysis.gossip_findings` and `cached_versions` are keyed by the normalized
    /// name, so the planner finds GOSSIP data for a declared `Django` under `django` — the
    /// same key `check` and hover use, with no declared-spelling fallback.
    #[test]
    fn test_plan_updates_gossip_lookup_uses_normalized_name() {
        let lowercase_formatter: deps_core::test_util::StubFormatter =
            deps_core::test_util::StubFormatter::new().with_lowercase_names();
        let content = "Django = \"1.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        // Well outside any realistic local cooldown window — if the GOSSIP-Active verdict is
        // missed (the bug), this dependency falls through to the local heuristic and clears.
        let old_published_at = deps_core::PublishTime::from_unix_secs(10_000 - 30 * 24 * 60 * 60);
        let mut versions = HashMap::new();
        versions.insert(
            NormalizedName::for_test("django"),
            PackageVersions::latest_only("2.0.0").with_published_at(old_published_at),
        );
        let mut analysis = test_analysis_with(
            vec![test_dep(
                "Django",
                "1.0.0",
                Range::new(Position::new(0, 10), Position::new(0, 15)),
            )],
            versions,
            lowercase_formatter.for_dependency::<TestDep>(),
        );
        let mut gossip = HashMap::new();
        gossip.insert(
            NormalizedName::for_test("django"),
            deps_core::test_util::stub_gossip_findings(
                "2.0.0",
                Some(deps_core::GossipCooldown::new(
                    deps_core::PublishTime::from_unix_secs(10_000 + 1_000),
                    deps_core::GossipRiskLevel::High,
                )),
            )
            .into(),
        );
        analysis.gossip_findings = gossip;

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(1_000),
            },
            now,
        );

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "the GOSSIP-Active cooldown keyed 'django' must be detected for declared 'Django': {:?}",
            plan.items[0].outcome
        );
    }

    /// Code review (M2 minor, strengthened `OccurrenceKey`): two different packages whose
    /// `name_range` collides (`TestDep::name_range` always returns `Range::default()`, modeling
    /// Gradle/Composer's degraded-parsing paths) must never swap fallback edits or requirement
    /// checks — each occurrence's distinct `version_range` disambiguates them.
    #[test]
    fn test_plan_updates_name_range_collision_does_not_swap_occurrences() {
        let content = "alpha = \"=1.0.0\"\nbeta = \"=9.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_900); // within cooldown

        // Spec 076: exact pins, with `latest` a major-version bump OUTSIDE the caret range a
        // bare-rendered fallback edit compiles to (`^1.1.0` excludes `2.0.0`; `^9.1.0` excludes
        // `10.0.0`) — otherwise the two-phase guard's d1 check would correctly fail closed
        // (spec 076 §1's documented auto-following-ecosystem case), which is not what this
        // test's own point (no cross-occurrence swap) is about.
        let mut versions = HashMap::new();
        versions.insert(
            NormalizedName::for_test("alpha"),
            // `available` must list both the exact-pin R0's own floor ("1.0.0") and the
            // fallback itself ("1.1.0"), or the guard's fail-closed `FallbackUnlisted`/floor
            // checks reject before this test's own cross-occurrence scenario is exercised.
            PackageVersions::new(
                deps_core::ConcreteVersion::new("2.0.0"),
                std::sync::Arc::from(vec![
                    deps_core::ConcreteVersion::new("2.0.0"),
                    deps_core::ConcreteVersion::new("1.1.0"),
                    deps_core::ConcreteVersion::new("1.0.0"),
                ]),
            )
            .with_published_at(published_at)
            .with_cooldown_fallback(deps_core::lsp_helpers::CooldownFallback::new(
                "1.1.0".into(),
                deps_core::PublishTime::from_unix_secs(1_000),
            )),
        );
        versions.insert(
            NormalizedName::for_test("beta"),
            PackageVersions::new(
                deps_core::ConcreteVersion::new("10.0.0"),
                std::sync::Arc::from(vec![
                    deps_core::ConcreteVersion::new("10.0.0"),
                    deps_core::ConcreteVersion::new("9.1.0"),
                    deps_core::ConcreteVersion::new("9.0.0"),
                ]),
            )
            .with_published_at(published_at)
            .with_cooldown_fallback(deps_core::lsp_helpers::CooldownFallback::new(
                "9.1.0".into(),
                deps_core::PublishTime::from_unix_secs(1_000),
            )),
        );

        let analysis = test_analysis_with(
            vec![
                test_dep(
                    "alpha",
                    "=1.0.0",
                    Range::new(Position::new(0, 9), Position::new(0, 15)),
                ),
                test_dep(
                    "beta",
                    "=9.0.0",
                    Range::new(Position::new(1, 8), Position::new(1, 14)),
                ),
            ],
            versions,
            RealSemverFormatter,
        );
        let reparse = reparse_quoted_deps(vec![
            ("alpha", Position::new(0, 9)),
            ("beta", Position::new(1, 8)),
        ]);

        let plan = plan_updates(
            &analysis,
            content,
            &reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(1_000),
            },
            now,
        );

        assert_eq!(plan.items.len(), 2, "{:?}", plan.items);
        let alpha = plan
            .items
            .iter()
            .find(|i| i.name == "alpha")
            .expect("alpha item present");
        let beta = plan
            .items
            .iter()
            .find(|i| i.name == "beta")
            .expect("beta item present");
        assert_eq!(
            alpha.target(),
            Some(&ConcreteVersion::from("1.1.0")),
            "alpha must get its own fallback, not beta's: {alpha:?}"
        );
        assert_eq!(
            beta.target(),
            Some(&ConcreteVersion::from("9.1.0")),
            "beta must get its own fallback, not alpha's: {beta:?}"
        );
        assert_matches!(alpha.outcome, Outcome::Applied { .. });
        assert_matches!(beta.outcome, Outcome::Applied { .. });
    }

    /// Code review (severity upgrade over the earlier "attribution only, never a wrong write"
    /// signoff): the SAME package declared twice, both occurrences degrading to the identical
    /// `name_range` (`TestDep::name_range` always returns `Range::default()`, modeling
    /// Gradle/Composer's degraded-position parsing) but with distinct `version_range`s, is a
    /// genuine collision the planner cannot disambiguate from `UpdateCandidate` alone. Proves the
    /// fail-closed fix: neither occurrence's FR-003 downgrade guard runs against the other's
    /// declared requirement, and neither gets a swapped/incorrect fallback write — both
    /// conservatively skip as `WithinFreshnessCooldown` with their own unmodified `latest`.
    #[test]
    fn test_plan_updates_true_name_range_collision_fails_closed_on_both_occurrences() {
        let content = "pkg = \"1.0.0\"\npkg = \"5.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_900); // within cooldown

        let mut versions = HashMap::new();
        versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.2.0")
                .with_published_at(published_at)
                .with_cooldown_fallback(deps_core::lsp_helpers::CooldownFallback::new(
                    "1.1.0".into(),
                    deps_core::PublishTime::from_unix_secs(1_000),
                )),
        );

        let analysis = test_analysis_with(
            vec![
                test_dep(
                    "pkg",
                    "1.0.0",
                    Range::new(Position::new(0, 7), Position::new(0, 12)),
                ),
                test_dep(
                    "pkg",
                    "5.0.0",
                    Range::new(Position::new(1, 7), Position::new(1, 12)),
                ),
            ],
            versions,
            FALLBACK_FORMATTER.for_dependency::<TestDep>(),
        );

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(1_000),
            },
            now,
        );

        assert_eq!(plan.items.len(), 2, "{:?}", plan.items);
        for item in &plan.items {
            assert_matches!(
                item.outcome,
                Outcome::Skipped {
                    reason: SkipReason::WithinFreshnessCooldown,
                    ..
                },
                "an unresolvable collision must fail closed, never approve a downgrade or a \
                 swapped write: {item:?}"
            );
            assert_eq!(
                item.target(),
                Some(&ConcreteVersion::from("1.2.0")),
                "target must stay the real (unmodified) latest, never a fallback picked via a \
                 collided lookup: {item:?}"
            );
        }
    }

    /// Team-lead/impl-critic follow-up: `fallback_by_key` used to build its map the same
    /// "collapse-then-key" way the old `dep_by_key` did, so on a collision `.collect()` kept only the
    /// last occurrence's fallback candidate — the other occurrence could then be resolved
    /// against a stolen `UpdateCandidate` in the `Unplannable` branch (rows 8/10/11), a
    /// mismatched `SkipReason`/attribution even though (per impl-critic's trace) it never
    /// produced a wrong write. `pkg`'s two occurrences collide on `(name, name_range)`: one has
    /// a perfectly valid, independently-Applicable fallback; the other's fallback is
    /// structurally broken (`NonLiteralSpan`, its declared requirement doesn't match the
    /// manifest text at its own span). Excluding collision keys from `fallback_by_key` (mirroring
    /// `dep_by_key`) means NEITHER occurrence gets a fallback candidate at all — both fail closed
    /// closed, never `Applied` and never one silently wearing the other's `UnplannableReason`: the
    /// first keeps the cooldown reason, the second reports its own span (#2402).
    #[test]
    fn test_plan_updates_mixed_planned_unplannable_collision_keeps_each_occurrences_own_reason() {
        let content = "pkg = \"1.0.0\"\npkg = \"1.0.0\"\n";
        let now = deps_core::PublishTime::from_unix_secs(10_000);
        let published_at = deps_core::PublishTime::from_unix_secs(9_900); // within cooldown

        let mut versions = HashMap::new();
        versions.insert(
            NormalizedName::for_test("pkg"),
            PackageVersions::latest_only("1.2.0")
                .with_published_at(published_at)
                .with_cooldown_fallback(deps_core::lsp_helpers::CooldownFallback::new(
                    "1.1.0".into(),
                    deps_core::PublishTime::from_unix_secs(1_000),
                )),
        );

        let analysis = test_analysis_with(
            vec![
                // occ1: requirement matches the manifest text — a genuinely valid,
                // independently-Applicable fallback candidate in isolation.
                test_dep(
                    "pkg",
                    "1.0.0",
                    Range::new(Position::new(0, 7), Position::new(0, 12)),
                ),
                // occ2: declared requirement ("9.9.9") does not match the manifest text
                // ("1.0.0") at its own span — always `Unplannable(NonLiteralSpan)`,
                // independent of which registry view (latest/fallback) classifies it.
                test_dep(
                    "pkg",
                    "9.9.9",
                    Range::new(Position::new(1, 7), Position::new(1, 12)),
                ),
            ],
            versions,
            FALLBACK_FORMATTER.for_dependency::<TestDep>(),
        );

        let plan = plan_updates(
            &analysis,
            content,
            &never_reparse,
            &[],
            &IgnoreRules::empty(),
            deps_core::FreshnessSettings::Enabled {
                cooldown: deps_core::CooldownWindow::from_secs(1_000),
            },
            now,
        );

        assert_eq!(plan.items.len(), 2, "{:?}", plan.items);
        assert_matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::WithinFreshnessCooldown,
                ..
            },
            "{:?}",
            plan.items
        );
        assert_matches!(
            plan.items[1].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    deps_core::edit::UnplannableReason::NonLiteralSpan
                )),
                ..
            },
            "{:?}",
            plan.items
        );
        assert_eq!(
            crate::exit::update_exit_code(&run_of(&plan)),
            crate::exit::EXIT_POLICY_VIOLATION
        );
    }

    /// #1820: a tag pin spelled without the `v` prefix that no published tag matches is rewritten
    /// to the published spelling, and the written text equals the printed target.
    #[test]
    fn test_plan_updates_unpublished_unprefixed_tag_pin_writes_published_spelling() {
        use deps_core::lsp_helpers::{CommitSha, TagIndex};
        use deps_engine::setup::{GithubActionsFormatter, parse_workflow_yaml};

        let content = "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@4.2.2\n";
        let uri = deps_core::test_util::test_uri("/test/.github/workflows/ci.yml");
        let parse_result = parse_workflow_yaml(content, &uri).expect("valid workflow");
        let commit = CommitSha::parse(&"a".repeat(40)).unwrap();
        let tag_index = std::sync::Arc::new(deps_engine::setup::RepositoryIndexes::default());
        tag_index.insert(
            PackageName::new("actions/checkout"),
            std::sync::Arc::new(TagIndex::from_tags([
                ("v4.2.2", &commit),
                ("v7.0.1", &commit),
            ])),
        );
        let mut analysis = test_analysis(vec![], cached("actions/checkout", "v7.0.1"));
        analysis.parse_result = stub_document_with(
            parse_result,
            GithubActionsFormatter::new(tag_index),
            EcosystemId::GithubActions,
        );
        analysis.uri = uri;
        analysis.ecosystem_id = EcosystemId::GithubActions;

        let plan = plan_updates_no_cooldown(&analysis, content, &[], &IgnoreRules::empty());

        assert_eq!(plan.items.len(), 1, "{:?}", plan.items);
        let Outcome::Applied { edit, target } = &plan.items[0].outcome else {
            panic!("expected Applied, got {:?}", plan.items[0].outcome);
        };
        assert_eq!(target.as_str(), "v7.0.1");
        assert_eq!(edit.new_text, "v7.0.1");
    }
}
