//! Shared parse -> lockfile -> fetch -> OSV pipeline.
//!
//! Extracted out of [`crate::report::check_manifest`] (spec 062) so `deps-cli update` (spec
//! 068, #1329) can reuse the identical classification inputs `check` builds, without
//! duplicating any of it.
//!
//! [`check_manifest`](crate::report::check_manifest) is now [`analyze_manifest`] followed by
//! `generate_diagnostics`/`to_finding` — no behavior change to `check` itself.

use deps_core::licenses::LicensePolicy;
use deps_core::lsp_helpers::{
    CachedVersionsMap, DependencyOutcomes, FormattedDependency, LatestVerdict,
    ResolvedCandidatesMap, ResolvedVersionsMap, resolve_scan_outcome,
};
use deps_core::osv::{
    LatestStatusMap, LockPresence, ScanOutcome, SkipReason, UnscannedClass, VulnKey, VulnKeys,
    VulnerabilityMap,
};
use deps_core::policy_config::FETCH_TIMEOUT_CEILING;
use deps_core::{
    Ecosystem, EcosystemId, FallbackView, GossipFindingsMap, GossipVersionLookup, LicenseSource,
    NormalizedName, PublishTime, VersionData, merge_gossip_findings,
};
use deps_engine::classify::diff::{
    merge_deprecations_after_fetch, merge_lookup_misses_after_fetch, merge_quarantines_after_fetch,
};
use deps_engine::classify::fetch::{
    FetchGossip, apply_fetch_outcomes, fetch_latest_versions_parallel, prepare_fetch,
};
use deps_engine::classify::gossip::{SettleDocument, settle_gossip_findings};
use deps_engine::classify::license::prefetch_tier3_licenses;
use deps_engine::classify::osv::{
    build_fallback_check_targets, build_latest_check_targets, build_scan_targets,
};
use deps_engine::classify::resolved::{
    LockfileLoad, forget_local_locked_misses, load_resolved_versions_with_gaps,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use crate::report::{CheckContext, CheckError, outcome_gap, unlocked_keys};

/// Which of [`analyze_manifest`]'s independent, network-touching phases (beyond the mandatory
/// registry version fetch) actually run.
///
/// Code review finding 6: before this type existed, `analyze_manifest` always ran both the
/// tier-3 license prefetch and the OSV scan, even for `deps-cli update`'s default mode — which
/// reads neither `ManifestAnalysis::licenses` nor `ManifestAnalysis::vulnerabilities` at all —
/// wasting a network round trip per dependency and burning shared rate-limit budgets (e.g.
/// Swift's 60 req/h unauthenticated GitHub budget) on every plain `deps-cli update` run.
///
/// # Examples
///
/// ```
/// use deps_cli::analyze::AnalysisScope;
///
/// let update_default_mode = AnalysisScope::update_default();
/// assert!(!update_default_mode.licenses);
/// assert!(!update_default_mode.vulnerabilities);
/// assert!(update_default_mode.gossip);
/// assert!(update_default_mode.cooldown_fallback);
///
/// let update_security_only = AnalysisScope::vulnerabilities_only();
/// assert!(!update_security_only.licenses);
/// assert!(update_security_only.vulnerabilities);
/// assert!(!update_security_only.gossip);
/// assert!(!update_security_only.cooldown_fallback);
/// ```
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is an independent phase-gate knob (license/vulnerability/gossip/\
              cooldown-fallback), not overlapping state a two-variant enum could express \
              more clearly — mirrors StubFormatter's identical rationale"
)]
#[derive(Debug, Clone, Copy)]
pub struct AnalysisScope {
    /// Whether to run the tier-3 license prefetch (Dart/Swift/Gradle/Deno — a no-op for every
    /// other ecosystem regardless of this flag). Only [`crate::report::check_manifest`] reads
    /// license data; no `update` mode does.
    pub licenses: bool,
    /// Whether to run the OSV vulnerability scan, subject to the existing
    /// `diagnostics.vulnerabilities_enabled`/`network.offline` policy gates either way. `check`
    /// and `update --security-only` both need this; `update`'s default mode does not.
    pub vulnerabilities: bool,
    /// Whether to run the spec 074 GOSSIP prefetch, subject to the existing `[gossip].enabled`
    /// policy gate either way (issue #1521 item 4). **Deliberately independent of
    /// `[freshness].enabled`** — spec 074 FR-002/FR-009/NFR-004 enumerate GOSSIP's gates
    /// exhaustively (`[gossip].enabled`, not offline, a `deps_dev_system`-covered ecosystem, a
    /// public-registry-content source) and never include freshness; GOSSIP and the local
    /// `freshness.cooldown_secs` heuristic are deliberately independent signals (NFR-004).
    /// `false` under `update --security-only`: that mode's fix
    /// target comes from the advisory's `recommended_fix()`, never the freshness/GOSSIP-filtered
    /// registry pick (FR-014), so the prefetch's result would never be read — an avoidable
    /// network call.
    pub gossip: bool,
    /// Whether to run the extra, uncapped OSV round verifying every held dependency's newest
    /// eligible version. `check` names it and `update`'s default mode writes it;
    /// `--security-only`'s fix target always comes from the advisory, so it skips the round.
    pub cooldown_fallback: bool,
}

impl AnalysisScope {
    /// Both phases run — [`crate::report::check_manifest`]'s scope, and the default for any
    /// caller that reads everything `ManifestAnalysis` can carry.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            licenses: true,
            vulnerabilities: true,
            gossip: true,
            cooldown_fallback: true,
        }
    }

    /// Only the OSV scan runs — `deps-cli update --security-only`'s scope. `gossip` is `false`
    /// (issue #1521 item 4): see [`Self::gossip`]'s doc.
    #[must_use]
    pub const fn vulnerabilities_only() -> Self {
        Self {
            licenses: false,
            vulnerabilities: true,
            gossip: false,
            cooldown_fallback: false,
        }
    }

    /// Neither the license nor the vulnerability-classification phase runs —
    /// `deps-cli update`'s default-mode scope. Named for that one caller (not `none()`,
    /// its pre-#1517 name) since [`analyze_manifest`] still unconditionally runs the OSV
    /// **latest-check** (issue #1517) regardless of this scope: `update`'s default mode
    /// must never write a flagged/unverified `latest` into the manifest, so that check is
    /// not one of the two phases this scope can opt out of. `gossip` is `true`: default mode
    /// is exactly the consumer spec 074's cooldown filter exists for. `cooldown_fallback` is
    /// `true`: spec 075's fallback-candidate OSV round.
    #[must_use]
    pub const fn update_default() -> Self {
        Self {
            licenses: false,
            vulnerabilities: false,
            gossip: true,
            cooldown_fallback: true,
        }
    }
}

/// One manifest's fully-assembled classification inputs.
///
/// The parsed dependencies, every lock-file/registry/OSV-derived map [`VersionData`]
/// borrows, and the two registry/license-fetch incompleteness signals `check`/`update` both
/// need for their own exit-code decisions.
///
/// Built by [`analyze_manifest`]; call [`Self::version_data`] to get the borrowed
/// [`VersionData`] view [`deps_core::ParsedManifest::generate_diagnostics`] and
/// [`deps_core::edit::collect_update_candidates`]/[`deps_core::edit::plan_vulnerability_fix`] all
/// take.
pub struct ManifestAnalysis {
    /// The parsed manifest.
    pub parse_result: Box<dyn deps_core::ParsedManifest>,
    /// The manifest's file URI (derived from the path `analyze_manifest` was given).
    pub uri: url::Url,
    /// The instant this analysis ran, captured once (fix-cycle item 9/security L3).
    ///
    /// `analyze_manifest`'s own fallback-candidate OSV round (FR-010) and `deps-cli update`'s
    /// planner (`plan_updates`) must evaluate `cooldown_disposition` against the SAME `now` —
    /// two independent `PublishTime::now()` calls straddling the OSV round could, under
    /// backward clock skew, let the planner see a dependency as `Blocked` that the OSV-gating
    /// pass never verified a fallback for (`fallback_status` would then read `None`, degrading
    /// to `NotApplicable` and writing an unverified fallback). Callers building `plan_updates`'s
    /// `now` argument should use this field rather than calling `PublishTime::now()` again.
    pub now: PublishTime,
    /// The manifest's ecosystem.
    pub ecosystem_id: EcosystemId,
    /// Latest known versions and full version lists from the registry.
    pub cached_versions: CachedVersionsMap,
    /// Versions actually resolved in the lock file.
    pub resolved_versions: ResolvedVersionsMap,
    /// Every lock-file-resolved version for a package name, when more than one is retained
    /// (issue #649).
    pub resolved_version_candidates: ResolvedCandidatesMap,
    /// Yanked/deprecation/fetch-failure/no-comparable-versions findings from the fetch.
    pub outcomes: DependencyOutcomes,
    /// OSV scan results, when the scan ran (enabled and not offline).
    pub vulnerabilities: Option<VulnerabilityMap>,
    /// Phase B's per-key "latest" check result (issue #1517), when the check ran (enabled and
    /// not offline) — populated regardless of `AnalysisScope`, since `update`'s default mode
    /// needs this even though it opts out of both `licenses` and `vulnerabilities`. See
    /// [`deps_core::osv::LatestStatusMap`] for the map's fail-closed-on-absence contract.
    pub latest_status: Option<LatestStatusMap>,
    /// Spec 075 FR-010: a separate OSV verdict map for every occurrence's cooldown-fallback
    /// candidate, keyed identically to [`Self::latest_status`] but populated from a
    /// fallback-substituted version view — NEVER merged into [`Self::latest_status`], since
    /// [`LatestStatusMap`] has no version key and a merge would silently overwrite `latest`'s
    /// own verdict. `None` when [`AnalysisScope::cooldown_fallback`] is `false`, the OSV
    /// check is disabled/offline, or no dependency has a stored fallback candidate to verify
    /// (NFR-004: this round costs zero extra network calls in that case).
    pub fallback_status: Option<LatestStatusMap>,
    /// Spec 075 FR-010's fallback-substituted view of [`Self::cached_versions`] (only
    /// `latest` swapped for each dependency's stored cooldown-fallback candidate, when one
    /// exists) — the exact view this OSV round already built to verify a fallback candidate
    /// against, retained here so `deps-cli update`'s planner (`plan_updates`) can reuse it
    /// instead of recomputing an identical `cooldown_fallback_view` from scratch (issue
    /// #1551 finding 3). Same gate as [`Self::fallback_status`]: `None` when
    /// [`AnalysisScope::cooldown_fallback`] is `false`, or no dependency's `cooldown_disposition`
    /// actually differs from [`Self::cached_versions`] (NFR-004: nothing to substitute).
    pub cooldown_fallback_view: Option<FallbackView>,
    /// Already-computed GOSSIP findings (spec 074/075 FR-006), retained here instead of being
    /// discarded after the registry fetch — fixes `check`'s dead `with_gossip_prefetch` branch
    /// (`ManifestAnalysis::version_data` never called it before this field existed), so `check`
    /// and `update` consult the same [`deps_core::lsp_helpers::cooldown_disposition`] precedence
    /// end to end. Empty when GOSSIP is disabled/offline/unsupported, never absent.
    pub gossip_findings: GossipFindingsMap,
    /// License data backfilled from the registry fetch (tier 1) and the tier-3 prefetch,
    /// keyed by normalized package name.
    pub licenses: HashMap<NormalizedName, Vec<String>>,
    /// The resolved SPDX allow/deny license policy for this run.
    pub license_policy: LicensePolicy,
    /// How license strings were sourced (registry-declared SPDX vs. free text).
    pub license_source: LicenseSource,
    /// The [`deps_core::NetworkMode`] set for this run.
    pub network: deps_core::NetworkMode,
    /// Normalized package names whose registry fetch errored or timed out (`FetchResult::fetch_failed`,
    /// captured before [`apply_fetch_outcomes`] consumes it) — the two-signal input
    /// `deps-cli update --security-only`'s `Unfixable` classification needs (FR-011): a
    /// dependency is `Unfixable` when it appears here **or** has no [`Self::cached_versions`]
    /// entry.
    pub fetch_failed: HashSet<NormalizedName>,
    /// Whether at least one dependency's *version* registry fetch failed while not offline.
    pub registry_unreachable: bool,
    /// Whether at least one dependency's tier-3 license fetch timed out while not offline.
    pub license_fetch_incomplete: bool,
    /// The pre-fetch and post-fetch ref-probe passes taken together (specs 086/087); empty
    /// when offline or when the ecosystem has no probes.
    pub probe_report: deps_core::lsp_helpers::ProbeReport,
}

impl ManifestAnalysis {
    /// The borrowed [`VersionData`] view over this analysis's maps.
    #[must_use]
    pub fn version_data(&self) -> VersionData<'_> {
        let mut version_data = VersionData::new(&self.cached_versions, &self.resolved_versions)
            .with_resolved_version_candidates(&self.resolved_version_candidates)
            .with_outcomes(&self.outcomes)
            .with_ecosystem(self.ecosystem_id)
            .with_network(self.network)
            .with_license_source(self.license_source)
            .with_license_policy(&self.license_policy)
            .with_license_prefetch(&self.licenses)
            .with_gossip_prefetch(&self.gossip_findings)
            .with_now(self.now);
        if let Some(vulnerabilities) = self.vulnerabilities.as_ref() {
            version_data = version_data.with_vulnerabilities(vulnerabilities);
        }
        if let Some(latest_status) = self.latest_status.as_ref() {
            version_data = version_data.with_latest_status(latest_status);
        }
        if let Some(fallback_status) = self.fallback_status.as_ref() {
            version_data = version_data.with_fallback_status(fallback_status);
        }
        version_data
    }

    /// Whether any [`deps_core::lsp_helpers::RequirementStatus::Outdated`] dependency actually
    /// in scope for this run's plan (per `package_filter`/`ignore_rules`, issue #1517 critique
    /// S4) came back [`LatestVerdict::Unverified`] (issue #1517) — a transient OSV
    /// failure/timeout, or the check never having run at all despite being enabled. Callers
    /// (`deps-cli update`'s default mode) treat this the same as
    /// [`Self::registry_unreachable`]: abort the whole run rather than silently omitting just
    /// the affected dependency from the plan, since an unverifiable check must never be
    /// mistaken for a clean one.
    ///
    /// `package_filter` is matched via `crate::update::is_requested`, and `ignore_rules` via
    /// [`crate::update::ignore::IgnoreRules::matches_name`] (a name-only match, deliberately not
    /// [`crate::update::ignore::IgnoreRules::skip_reason`]'s kind-scoped one: this abort-check
    /// runs before any concrete `current`/target pair exists to classify an [`UpdateKind`] from).
    /// A dependency this widens past scope (a kind-scoped ignore rule that would not actually
    /// have matched this update) is not a regression: `deps_core::edit::collect_update_candidates`
    /// applies the exact same [`FormattedDependency::latest_verdict`] gate per-candidate independently, so an
    /// unverified `latest` for it still surfaces as `Skipped(NotSafelyEditable(LatestUnverified))`
    /// in the final plan (a nonzero exit) rather than silently vanishing — this check only
    /// controls whether the *whole run* aborts early with a clearer message, not whether the
    /// unverified dependency itself is ever caught.
    ///
    /// [`UpdateKind`]: deps_core::edit::UpdateKind
    #[must_use]
    pub fn has_unverified_latest_check(
        &self,
        package_filter: &[String],
        ignore_rules: &crate::update::ignore::IgnoreRules,
    ) -> bool {
        let formatter = self.parse_result.formatter();
        let vuln_keys = self.vulnerability_keys();
        let mut unverified = false;
        self.parse_result
            .for_each_formatted_dependency(&mut |bound| {
                unverified = unverified
                    || self.is_unverified_in_scope(
                        bound,
                        &vuln_keys,
                        formatter,
                        package_filter,
                        ignore_rules,
                    );
            });
        unverified
    }

    /// Names of the requested dependencies whose OSV.dev query failed, which a later run may
    /// clear.
    ///
    /// `deps-cli update --security-only` aborts when this is non-empty, since such a dependency
    /// would otherwise read as having nothing to fix. Skips no retry clears are not listed, or
    /// one of them would block every run: a repository that does not exist or is private (its
    /// name is never confirmed), a truncated tag or advisory list, a private registry. A failed
    /// registry fetch is refused earlier, by [`crate::update::run::check_gates`].
    /// [`Self::advisory_coverage_gaps`] names them all.
    ///
    /// `package_filter` is matched as the planners match `--package`; an empty filter requests
    /// every dependency. Names are sorted, deduplicated and empty when no scan ran at all.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(analysis: &deps_cli::analyze::ManifestAnalysis) {
    /// let unscanned = analysis.incomplete_advisory_scans(&[]);
    /// assert!(unscanned.is_empty(), "not checked: {unscanned:?}");
    /// # }
    /// ```
    #[must_use]
    pub fn incomplete_advisory_scans(&self, package_filter: &[String]) -> Vec<String> {
        let vuln_keys = self.vulnerability_keys();
        self.requested_scans(package_filter, &vuln_keys, |_, outcome| match outcome {
            // Narrower than `UnscannedClass::Transient`: no retry clears its other skips here.
            ScanOutcome::Skipped(reason) => *reason == SkipReason::QueryFailed,
            // A hit does not excuse the part of the scan that failed: its fixes are unknown.
            ScanOutcome::Vulnerable(found) => {
                found.advisories.unanswered() == Some(SkipReason::QueryFailed)
            }
            ScanOutcome::Clean => false,
        })
    }

    /// Names of the requested dependencies whose vulnerability data is a coverage gap, as
    /// `check --fail-on unchecked` counts it: a superset of
    /// [`Self::incomplete_advisory_scans`] that also holds skips no retry clears, such as a
    /// private registry, an unconfirmed repository name or an unevaluable advisory range.
    ///
    /// `lock` says whether a lock file backed this analysis, and `package_filter` is matched
    /// as in [`Self::incomplete_advisory_scans`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(analysis: &deps_cli::analyze::ManifestAnalysis) {
    /// use deps_core::osv::LockPresence;
    ///
    /// for name in analysis.advisory_coverage_gaps(&[], LockPresence::Found) {
    ///     eprintln!("not checked: {name}");
    /// }
    /// # }
    /// ```
    #[must_use]
    pub fn advisory_coverage_gaps(
        &self,
        package_filter: &[String],
        lock: LockPresence,
    ) -> Vec<String> {
        let vuln_keys = self.vulnerability_keys();
        let unlocked = unlocked_keys(self.parse_result.as_ref(), &vuln_keys);
        self.requested_scans(package_filter, &vuln_keys, |key, outcome| {
            outcome_gap(outcome, key, lock, &unlocked).is_some()
        })
    }

    /// Names of the requested dependencies that had no concrete version to scan, whether or not
    /// a lock file exists.
    ///
    /// Without a lock file such a skip is not in [`Self::advisory_coverage_gaps`], yet the
    /// dependency was never checked, so `deps-cli update --security-only` must still name it.
    /// [`SkipReason::VersionSelector`] entries are left out: they declare no version in use.
    ///
    /// `package_filter` is matched as in [`Self::incomplete_advisory_scans`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(analysis: &deps_cli::analyze::ManifestAnalysis) {
    /// for name in analysis.unversioned_advisory_scans(&[]) {
    ///     eprintln!("no version to check: {name}");
    /// }
    /// # }
    /// ```
    #[must_use]
    pub fn unversioned_advisory_scans(&self, package_filter: &[String]) -> Vec<String> {
        let vuln_keys = self.vulnerability_keys();
        self.requested_scans(package_filter, &vuln_keys, |_, outcome| {
            // A version selector (go.mod `exclude`) declares no version in use.
            matches!(outcome, ScanOutcome::Skipped(reason)
                if *reason != SkipReason::VersionSelector
                    && reason.unscanned_class() == UnscannedClass::NoConcreteVersion)
        })
    }

    fn vulnerability_keys(&self) -> VulnKeys {
        self.parse_result.vulnerability_keys(
            &self.resolved_versions,
            Some(&self.resolved_version_candidates),
        )
    }

    /// Sorted, deduplicated names of the requested dependencies whose scan outcome `selected`
    /// accepts.
    fn requested_scans(
        &self,
        package_filter: &[String],
        vuln_keys: &VulnKeys,
        selected: impl Fn(&VulnKey, &ScanOutcome) -> bool,
    ) -> Vec<String> {
        let Some(vulnerabilities) = self.vulnerabilities.as_ref() else {
            return Vec::new();
        };
        let formatter = self.parse_result.formatter();
        let mut names = BTreeSet::new();
        self.parse_result
            .for_each_formatted_dependency(&mut |bound| {
                let dep = bound.dependency();
                let key = deps_core::PackageKey::new(dep.name(), formatter);
                if !crate::update::is_requested(package_filter, key.normalized(), formatter) {
                    return;
                }
                let scan_key = deps_core::osv::vuln_key_for(dep, Some(vuln_keys), formatter);
                if resolve_scan_outcome(vulnerabilities, dep, Some(vuln_keys), &key)
                    .is_some_and(|outcome| selected(&scan_key, outcome))
                {
                    names.insert(dep.name().as_str().to_string());
                }
            });
        names.into_iter().collect()
    }

    fn is_unverified_in_scope(
        &self,
        bound: &dyn FormattedDependency<'_>,
        vuln_keys: &VulnKeys,
        formatter: &dyn deps_core::lsp_helpers::EcosystemFormatter,
        package_filter: &[String],
        ignore_rules: &crate::update::ignore::IgnoreRules,
    ) -> bool {
        let dep = bound.dependency();
        let key = deps_core::PackageKey::new(dep.name(), formatter);
        // A declaration no bulk update moves, or a non-registry source, is never written, so it
        // cannot be left unverified.
        if dep
            .rewrite_restriction()
            .is_some_and(|restriction| !restriction.is_bulk_candidate())
            || !formatter.can_resolve_source(&dep.source())
            || !crate::update::is_requested(package_filter, key.normalized(), formatter)
            || ignore_rules.matches_name(key.normalized())
        {
            return false;
        }
        let Some(cached) = self.cached_versions.get(key.normalized()) else {
            return false;
        };
        let cached = cached.for_declaration(dep.version_requirement(), formatter);
        let cached = cached.as_ref();
        let latest = &cached.latest;
        let Some(version_req) = dep.version_requirement() else {
            return false;
        };
        if bound.requirement_status_against(version_req, cached)
            != deps_core::lsp_helpers::RequirementStatus::Outdated
        {
            return false;
        }
        matches!(
            bound.latest_verdict(
                self.latest_status.as_ref(),
                Some(vuln_keys),
                &key,
                latest.as_str(),
            ),
            LatestVerdict::Unverified
        )
    }
}

/// A manifest that exists only as text, identified by an opaque URI that reads no file.
///
/// # Examples
///
/// ```
/// use deps_cli::analyze::UnsavedManifest;
///
/// let uri = url::Url::parse("untitled:package.json")?;
/// assert!(UnsavedManifest::new(uri, "package.json".into()).is_some());
///
/// let uri = url::Url::parse("file:///tmp/package.json")?;
/// assert!(UnsavedManifest::new(uri, "package.json".into()).is_none());
/// # Ok::<(), url::ParseError>(())
/// ```
#[derive(Debug, Clone)]
pub struct UnsavedManifest {
    uri: url::Url,
    display_path: std::path::PathBuf,
}

impl UnsavedManifest {
    /// `None` when `uri` could be resolved against a directory or names a file.
    #[must_use]
    pub fn new(uri: url::Url, display_path: std::path::PathBuf) -> Option<Self> {
        (uri.cannot_be_a_base() && uri.to_file_path().is_err())
            .then_some(Self { uri, display_path })
    }
}

/// Where the manifest being analyzed lives.
#[derive(Debug, Clone, Copy)]
pub enum ManifestLocation<'a> {
    /// A file: lock files and workspace configuration are resolved next to it.
    File(&'a Path),
    /// Unsaved text: no path is derived from it and no file is read for it.
    Unsaved(&'a UnsavedManifest),
}

impl ManifestLocation<'_> {
    /// The URI the parser sees, or `None` when a path has no file URI.
    fn uri(self) -> Option<url::Url> {
        match self {
            Self::File(path) => crate::report::path_to_uri(path),
            Self::Unsaved(manifest) => Some(manifest.uri.clone()),
        }
    }

    fn error_path(self) -> std::path::PathBuf {
        match self {
            Self::File(path) => path.to_path_buf(),
            Self::Unsaved(manifest) => manifest.display_path.clone(),
        }
    }
}

/// Parses `content`, resolves in-use/lock-file versions, and fetches latest registry versions.
///
/// Per `scope`, also runs the tier-3 license prefetch and/or an OSV scan (each additionally
/// subject to its own existing policy/offline gates either way).
///
/// The shared prefix [`crate::report::check_manifest`] and `deps-cli update` both need,
/// extracted verbatim from `check_manifest`'s former body (spec 068 T007). `scope` exists so
/// `update`'s default mode (which reads neither `licenses` nor `vulnerabilities`) does not pay
/// for phases nothing in its plan consumes — see [`AnalysisScope`]'s doc (code review finding
/// 6).
///
/// Result of [`analyze_manifest_with_gaps`]: the manifest analysis together with the
/// lock-file presence and any directory-walk gaps encountered while locating it.
pub struct AnalyzedManifest {
    /// The assembled classification inputs for the manifest.
    pub analysis: ManifestAnalysis,
    /// Whether a lock file (or a discovery failure/gap) was observed for this manifest.
    pub lock_presence: deps_core::osv::LockPresence,
    /// Directory-walk gaps encountered while locating the manifest's lock file.
    pub walk_gaps: deps_core::fs_probe::WalkGaps,
}

/// Parses `content`, loads lock-file versions, fetches registry metadata and (per `scope`)
/// tier-3 licenses/OSV/GOSSIP data for `manifest_path`.
///
/// # Errors
///
/// Returns [`CheckError::InvalidPath`] if `manifest_path` cannot be represented as a file
/// URI, or [`CheckError::Parse`] if `content` fails to parse as this ecosystem's manifest
/// format.
pub async fn analyze_manifest(
    ecosystem: &Arc<dyn Ecosystem>,
    manifest_path: &Path,
    content: &str,
    ctx: &CheckContext,
    scope: AnalysisScope,
) -> Result<ManifestAnalysis, CheckError> {
    let analyzed =
        analyze_manifest_with_gaps(ecosystem, manifest_path, content, ctx, scope).await?;
    analyzed.walk_gaps.warn("lock file discovery");
    Ok(analyzed.analysis)
}

/// Like [`analyze_manifest`], also returning lock presence and discovery [`WalkGaps`].
///
/// Reuses the single lock-file lookup from analysis so `check` surfaces gaps without
/// repeating lock discovery.
///
/// [`WalkGaps`]: deps_core::fs_probe::WalkGaps
///
/// # Errors
///
/// Same as [`analyze_manifest`]: returns [`CheckError::InvalidPath`] or [`CheckError::Parse`].
pub async fn analyze_manifest_with_gaps(
    ecosystem: &Arc<dyn Ecosystem>,
    manifest_path: &Path,
    content: &str,
    ctx: &CheckContext,
    scope: AnalysisScope,
) -> Result<AnalyzedManifest, CheckError> {
    analyze_manifest_at(
        ManifestLocation::File(manifest_path),
        ecosystem,
        content,
        ctx,
        scope,
    )
    .await
}

/// [`analyze_manifest_with_gaps`] for a [`ManifestLocation`]; unsaved text has no lock data.
///
/// # Errors
///
/// Same as [`analyze_manifest`].
#[expect(
    clippy::too_many_lines,
    reason = "parse, fetch, OSV and report stages share one CheckContext borrow"
)]
pub async fn analyze_manifest_at(
    location: ManifestLocation<'_>,
    ecosystem: &Arc<dyn Ecosystem>,
    content: &str,
    ctx: &CheckContext,
    scope: AnalysisScope,
) -> Result<AnalyzedManifest, CheckError> {
    // Fix-cycle item 9/security L3: captured once, threaded through this function's own
    // fallback-OSV-round gate below and stored on the returned `ManifestAnalysis` for
    // `plan_updates` to reuse — never a second independent `PublishTime::now()` call.
    let now = PublishTime::now();
    let uri = location.uri().ok_or_else(|| CheckError::InvalidPath {
        path: location.error_path(),
    })?;
    let network = ctx.policy.network.mode();
    let (parse_result, pre_fetch_report) =
        deps_engine::probe::parse_with_pre_fetch_probes(ecosystem, content, &uri, network)
            .await
            .map_err(|source| CheckError::Parse {
                path: location.error_path(),
                source,
            })?;
    let formatter = ecosystem.formatter();
    let ecosystem_id = ecosystem.ecosystem_id();

    let (load, walk_gaps) = match location {
        ManifestLocation::File(_) => {
            let outcome =
                load_resolved_versions_with_gaps(&uri, &ctx.lockfile_cache, ecosystem.as_ref())
                    .await;
            (outcome.load, outcome.gaps)
        }
        ManifestLocation::Unsaved(_) => (LockfileLoad::Absent, Default::default()),
    };
    let lock_presence = match &load {
        LockfileLoad::Absent => deps_core::osv::LockPresence::Absent,
        LockfileLoad::Loaded { .. } | LockfileLoad::Failed => deps_core::osv::LockPresence::Found,
    };
    let (resolved_versions, resolved_version_candidates) = load.into_maps();

    let prep = prepare_fetch(
        parse_result.as_ref(),
        &resolved_versions,
        &resolved_version_candidates,
    );
    let collided_names = prep.collided_names;
    let attempted_names: Vec<NormalizedName> = prep
        .dep_sources
        .iter()
        .map(|(key, _)| key.normalized().clone())
        .collect();

    // Spec 074 FR-002: one batch prefetch per manifest, mirroring `prefetch_tier3_licenses`'s
    // own "prefetch once, thread the result through" shape below. `None` when
    // `!ctx.policy.gossip.enabled` short-circuits `fetch_gossip_findings_batch` before any
    // HTTP call (FR-009) — construction of `ctx.deps_dev` itself is unconditional (FR-001).
    // Issue #1521 item 4: also `None` under `scope.gossip == false` (`update --security-only`,
    // whose fix target never reads a GOSSIP-filtered `latest` at all) — see `AnalysisScope::gossip`'s
    // doc for why this is *not* additionally gated on `ctx.policy.freshness.enabled`.
    let gossip_client = (scope.gossip && ctx.policy.gossip.enabled).then_some(&ctx.deps_dev);
    let mut gossip_findings = deps_core::lsp_helpers::fetch_gossip_findings_batch(
        ecosystem_id,
        parse_result.as_ref(),
        formatter,
        network,
        gossip_client,
    )
    .await;
    // The batch above covers default versions; older ones are asked about one by one.
    let gossip_lookup = GossipVersionLookup::new(
        ecosystem_id,
        parse_result.as_ref(),
        formatter,
        network,
        gossip_client,
    );

    let mut fetch_result = fetch_latest_versions_parallel(
        ecosystem_id,
        ecosystem.registry(),
        prep.dep_sources,
        &prep.in_use,
        None,
        ctx.policy.freshness.to_freshness(),
        prep.demand,
        ctx.policy.cache.fetch_timeout,
        ctx.policy.cache.max_concurrent_fetches,
        &prep.selection_context,
        FetchGossip {
            known: Some(&gossip_findings),
            lookup: gossip_lookup.as_ref(),
        },
    )
    .await;
    merge_gossip_findings(
        &mut gossip_findings,
        std::mem::take(&mut fetch_result.gossip_findings),
    );
    forget_local_locked_misses(
        &mut fetch_result,
        &uri,
        &ctx.lockfile_cache,
        ecosystem.as_ref(),
    )
    .await;
    let post_fetch_report = deps_engine::probe::run_background_probes(
        parse_result.as_ref(),
        deps_core::lsp_helpers::ProbePhase::PostFetch,
        network,
    )
    .await;
    // `fetch_failed` (genuine failures only), not `failure_summary`'s count, which also
    // includes not-found lookups — using that here made a typo'd dependency exit 2 every run.
    let registry_unreachable = network.is_online() && !fetch_result.fetch_failed.is_empty();
    // Captured before `apply_fetch_outcomes` consumes `fetch_result.fetch_failed` below —
    // `deps-cli update --security-only`'s FR-011 two-signal `Unfixable` rule needs the raw
    // set independently of the yanked/deprecation-merged `DependencyOutcomes`.
    let fetch_failed: HashSet<NormalizedName> = fetch_result.fetch_failed.keys().cloned().collect();

    let mut outcomes = DependencyOutcomes::new();
    let completed_names: Vec<NormalizedName> = attempted_names
        .iter()
        .filter(|name| !fetch_failed.contains(*name))
        .cloned()
        .collect();
    apply_fetch_outcomes(
        &mut outcomes,
        fetch_result.yanked_versions,
        fetch_result.fetch_failed,
        collided_names,
    );
    merge_deprecations_after_fetch(&mut outcomes, &completed_names, fetch_result.deprecations);
    merge_quarantines_after_fetch(&mut outcomes, &completed_names, fetch_result.quarantines);
    merge_lookup_misses_after_fetch(&mut outcomes, &attempted_names, fetch_result.lookup_misses);
    let cached_versions = fetch_result.versions;
    if let Some(lookup) = &gossip_lookup {
        let wait = ctx.policy.cache.fetch_timeout.as_duration();
        settle_gossip_findings(
            lookup,
            SettleDocument {
                manifest: parse_result.as_ref(),
                cached_versions: &cached_versions,
                resolved_versions: &resolved_versions,
                resolved_version_candidates: &resolved_version_candidates,
            },
            ctx.policy.freshness.to_freshness(),
            &mut gossip_findings,
            &mut fetch_result.lookaheads,
            tokio::time::Instant::now() + wait.min(FETCH_TIMEOUT_CEILING),
        )
        .await;
    }
    // Tier-1 license backfill (issue #660/#661 precedent): populated for native-list
    // ecosystems (PyPI, Composer) whose registry response carries a license field.
    let mut licenses = fetch_result.licenses;

    // Hoisted so both the tier-3 gate below and the returned `ManifestAnalysis` share one
    // computed policy (issue #1133 critic M1).
    let license_policy = ctx.policy.license_policy.to_policy();

    // Tier-3 license prefetch (issue #1133, populated for Dart/Swift/Gradle/Deno, a no-op
    // for every other ecosystem — see `deps_engine::classify::license`'s doc) and the OSV
    // scan are independent (OSV never reads licenses) and both make network round trips, so
    // they run concurrently via `tokio::join!` rather than sequentially (critic M2) —
    // mirrors `deps-lsp`, which spawns both as separate concurrent tasks.
    //
    // Only `!offline` is gated here — the non-empty-`license_policy` check (critic M1) is
    // enforced *inside* `prefetch_tier3_licenses` itself (code-review finding #3), not
    // re-derived at this call site, so it can't be silently forgotten by a future caller:
    // `licenses`' only consumer in this crate is `apply_license_policy_rule`, a no-op when
    // no policy is configured, so with the default (empty) policy this call would otherwise
    // issue N network round trips for a result nothing reads — burning Swift's
    // unauthenticated 60 req/h GitHub budget among others for nothing. `scope.licenses` adds a
    // second, caller-declared reason to skip this entirely (code review finding 6) — no
    // `update` mode ever reads `ManifestAnalysis::licenses`.
    let run_tier3_prefetch = scope.licenses && network.is_online();
    let tier3_license_fetch = async {
        if run_tier3_prefetch {
            prefetch_tier3_licenses(
                ecosystem.as_ref(),
                parse_result.as_ref(),
                &resolved_versions,
                &resolved_version_candidates,
                &license_policy,
                ctx.policy.cache.fetch_timeout,
                ctx.policy.cache.max_concurrent_fetches,
            )
            .await
        } else {
            deps_engine::classify::license::TierThreeLicenseFetch::default()
        }
    };

    // `scope.vulnerabilities` (code review finding 6): `update`'s default mode never reads
    // `ManifestAnalysis::vulnerabilities`, so it declares this scope out entirely rather than
    // paying for a scan nothing consumes.
    let run_osv_scan = scope.vulnerabilities && ctx.policy.osv_checks().is_active();
    let osv_scan = async {
        if run_osv_scan {
            let (targets, skipped) = build_scan_targets(
                parse_result.as_ref(),
                &resolved_versions,
                &resolved_version_candidates,
            );
            let mut vulns = skipped;
            if !targets.is_empty() {
                let timeout = ctx
                    .policy
                    .cache
                    .fetch_timeout
                    .as_duration()
                    .min(FETCH_TIMEOUT_CEILING);
                let scanned = ctx.osv.scan(ecosystem_id, &targets, timeout).await;
                vulns.extend(scanned);
            }
            Some(vulns)
        } else {
            None
        }
    };

    // Issue #1517: unconditional on `scope` (unlike the OSV vulnerability scan above) —
    // `update`'s default mode never reads `ManifestAnalysis::vulnerabilities`, but it always
    // needs to know whether the `latest` it's about to write is itself safe. Still gated on
    // the same `vulnerabilities_enabled`/`!offline` policy every other OSV call respects.
    let run_latest_check = ctx.policy.osv_checks().is_active();

    // Spec 075 FR-010: the fallback-candidate OSV round only fires when
    // `scope.cooldown_fallback` is set AND at least one dependency's `cooldown_disposition`
    // found an eligible version — NFR-004: zero extra network calls
    // otherwise (a view with no substitute has nothing new to verify).
    let cooldown_fallback_view_map = scope
        .cooldown_fallback
        .then(|| {
            deps_core::lsp_helpers::cooldown_fallback_view(
                &cached_versions,
                &resolved_versions,
                &resolved_version_candidates,
                parse_result.as_ref(),
                Some(&gossip_findings),
                ctx.policy.freshness.to_freshness(),
                now,
            )
        })
        .filter(deps_core::FallbackView::is_substituted);
    let run_fallback_check = run_latest_check && cooldown_fallback_view_map.is_some();

    // FR-010: computed once and shared between the latest-status and fallback-status futures
    // below, instead of each independently re-deriving the same map.
    let vuln_keys = (run_latest_check || run_fallback_check).then(|| {
        parse_result.vulnerability_keys(&resolved_versions, Some(&resolved_version_candidates))
    });

    let candidate_tags = vuln_keys
        .as_ref()
        .map(|keys| deps_engine::classify::osv::candidate_tag_sources(parse_result.as_ref(), keys));

    let latest_check = async {
        let (true, Some(vuln_keys), Some(candidate_tags)) = (
            run_latest_check,
            vuln_keys.as_ref(),
            candidate_tags.as_ref(),
        ) else {
            return None;
        };
        let (targets, mut latest_status) = build_latest_check_targets(
            parse_result.as_ref(),
            &cached_versions,
            vuln_keys,
            candidate_tags,
        );
        if !targets.is_empty() {
            let timeout = ctx
                .policy
                .cache
                .fetch_timeout
                .as_duration()
                .min(FETCH_TIMEOUT_CEILING);
            let checked = ctx
                .osv
                .check_candidates(ecosystem_id, &targets, timeout)
                .await;
            latest_status.extend(checked);
        }
        Some(latest_status)
    };

    // Spec 075 FR-010: shares `build_latest_check_targets`'s classification (never a new
    // OSV-request builder) over the fallback-substituted view, so the fallback candidate is verified exactly the
    // way `latest` itself is. Result is a wholly separate map — never merged into
    // `latest_status` (see `ManifestAnalysis::fallback_status`'s doc for why).
    let fallback_check = async {
        let (true, Some(vuln_keys), Some(candidate_tags), Some(view)) = (
            run_fallback_check,
            vuln_keys.as_ref(),
            candidate_tags.as_ref(),
            cooldown_fallback_view_map.as_ref(),
        ) else {
            return None;
        };
        let (targets, mut fallback_status) =
            build_fallback_check_targets(parse_result.as_ref(), view, vuln_keys, candidate_tags);
        if !targets.is_empty() {
            let timeout = ctx
                .policy
                .cache
                .fetch_timeout
                .as_duration()
                .min(FETCH_TIMEOUT_CEILING);
            let checked = ctx
                .osv
                .check_candidates(ecosystem_id, &targets, timeout)
                .await;
            fallback_status.extend(checked);
        }
        Some(fallback_status)
    };

    let (tier3_result, vulnerabilities, latest_status, fallback_status): (
        _,
        Option<VulnerabilityMap>,
        _,
        _,
    ) = tokio::join!(tier3_license_fetch, osv_scan, latest_check, fallback_check);

    // Merged (not replaced) alongside the tier-1 backfill above via `entry().or_insert()`,
    // not `extend` (critic nit): the two sources are disjoint today (only Composer
    // populates `FetchResult::licenses`, and it's `RegistryDeclaredSpdx`, never a tier-3
    // ecosystem), but `or_insert` makes the intended precedence explicit — an
    // author-declared tier-1 license must win over a heuristic tier-3 one if that ever
    // stops holding, rather than whichever call happened to run last.
    for (name, license) in tier3_result.licenses {
        licenses.entry(name).or_insert(license);
    }
    // A confirmed tier-3 timeout feeds the same exit-2 "incomplete report" signal a
    // registry-unreachable manifest does, but through its own field (issue #1133 code-review
    // finding #1) — not `registry_unreachable` itself: a Maven Central outage while the
    // version registry is fully reachable is a different failure than an unreachable
    // registry, and a caller inspecting `registry_unreachable` must not be misled into
    // diagnosing the wrong system.
    let license_fetch_incomplete = tier3_result.timed_out > 0;

    Ok(AnalyzedManifest {
        analysis: ManifestAnalysis {
            parse_result,
            uri,
            now,
            ecosystem_id,
            cached_versions,
            resolved_versions,
            resolved_version_candidates,
            outcomes,
            vulnerabilities,
            latest_status,
            fallback_status,
            cooldown_fallback_view: cooldown_fallback_view_map,
            gossip_findings,
            licenses,
            license_policy,
            license_source: ecosystem.license_source(),
            network,
            fetch_failed,
            registry_unreachable,
            license_fetch_incomplete,
            probe_report: pre_fetch_report.merge(post_fetch_report),
        },
        lock_presence,
        walk_gaps,
    })
}

#[cfg(test)]
mod has_unverified_latest_check_tests {
    use super::ManifestAnalysis;
    use crate::update::ignore::IgnoreRules;
    use deps_core::licenses::LicensePolicy;
    use deps_core::lsp_helpers::{DependencyOutcomes, PackageVersions};
    use deps_core::osv::LatestStatusMap;
    use deps_core::parser::DependencySource;
    use deps_core::position::{Position, Range};
    use deps_core::test_util::StubFormatter;
    use deps_core::test_util::stub_document_with;
    use deps_core::{
        Dependency, EcosystemId, NormalizedName, PackageName, ParseResult, TypedParseResult,
        VersionReq,
    };
    use std::collections::{HashMap, HashSet};

    struct MockDep {
        name: PackageName,
        version_req: VersionReq,
        version_range: Range,
        restriction: Option<deps_core::RewriteRestriction>,
        source: DependencySource,
    }
    deps_core::impl_unprobed_dependency!(MockDep);
    impl Dependency for MockDep {
        fn name(&self) -> &PackageName {
            &self.name
        }
        fn name_range(&self) -> Range {
            Range::default()
        }
        fn version_requirement(&self) -> Option<&VersionReq> {
            Some(&self.version_req)
        }
        fn version_range(&self) -> Option<Range> {
            Some(self.version_range)
        }
        fn source(&self) -> DependencySource {
            self.source.clone()
        }
        fn rewrite_restriction(&self) -> Option<deps_core::RewriteRestriction> {
            self.restriction
        }
    }

    struct MockParseResult {
        deps: Vec<MockDep>,
        uri: url::Url,
    }
    impl ParseResult for MockParseResult {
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

    impl TypedParseResult for MockParseResult {
        type Dep = MockDep;

        fn own_dependencies(&self) -> &[MockDep] {
            &self.deps
        }
    }

    /// One outdated `serde` dependency ("1.0.0" -> cached latest "1.2.0"), with `latest_status`
    /// set to `Some(&empty map)` — the exact pre-phase-B/never-checked state `latest_verdict`
    /// treats as `Unverified` (fail closed).
    fn analysis_with_one_outdated_unverified_dep() -> ManifestAnalysis {
        analysis_with_one_dep(None, DependencySource::Registry)
    }

    fn analysis_with_one_dep(
        restriction: Option<deps_core::RewriteRestriction>,
        source: DependencySource,
    ) -> ManifestAnalysis {
        let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::latest_only("1.2.0"),
        );

        ManifestAnalysis {
            parse_result: stub_document_with(
                MockParseResult {
                    deps: vec![MockDep {
                        name: PackageName::new("serde"),
                        version_req: VersionReq::new("1.0.0"),
                        version_range: Range::new(Position::new(0, 9), Position::new(0, 14)),
                        restriction,
                        source,
                    }],
                    uri: uri.clone(),
                },
                StubFormatter::DEFAULT.for_dependency::<MockDep>(),
                EcosystemId::Cargo,
            ),
            uri,
            now: deps_core::PublishTime::now(),
            ecosystem_id: EcosystemId::Cargo,
            cached_versions,
            resolved_versions: HashMap::new(),
            resolved_version_candidates: HashMap::new(),
            outcomes: DependencyOutcomes::new(),
            vulnerabilities: None,
            latest_status: Some(LatestStatusMap::new()),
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

    /// Baseline: an unfiltered, unignored outdated dependency with no OSV verdict for its
    /// cached latest is reported as unverified.
    #[test]
    fn true_for_outdated_unverified_dependency_in_scope() {
        let analysis = analysis_with_one_outdated_unverified_dep();
        assert!(analysis.has_unverified_latest_check(&[], &IgnoreRules::empty(),));
    }

    /// A version selector gets no upgrade check, so it must never abort `update` (#2234).
    #[test]
    fn false_for_a_version_selector() {
        let analysis = analysis_with_one_dep(
            Some(deps_core::RewriteRestriction::VersionSelector),
            DependencySource::Registry,
        );
        assert!(!analysis.has_unverified_latest_check(&[], &IgnoreRules::empty()));
    }

    /// A go.mod replace target is never bulk-written, so it must never abort `update` (#2242).
    #[test]
    fn false_for_a_replacement_pin() {
        let analysis = analysis_with_one_dep(
            Some(deps_core::RewriteRestriction::ReplacementPin),
            DependencySource::Registry,
        );
        assert!(!analysis.has_unverified_latest_check(&[], &IgnoreRules::empty()));
    }

    /// A path dependency is never written, whatever another declaration cached under its name.
    #[test]
    fn false_for_a_path_dependency() {
        let analysis = analysis_with_one_dep(
            None,
            DependencySource::Path {
                path: "../serde".into(),
            },
        );
        assert!(!analysis.has_unverified_latest_check(&[], &IgnoreRules::empty()));
    }

    /// Issue #1517 critique S4: a `--package` filter that does not name the unverified
    /// dependency must exclude it from this abort-check, the same scoping
    /// `deps_cli::update::is_requested` applies to the actual plan.
    #[test]
    fn false_when_package_filter_excludes_the_dependency() {
        let analysis = analysis_with_one_outdated_unverified_dep();
        assert!(!analysis.has_unverified_latest_check(
            &["some-other-package".to_string()],
            &IgnoreRules::empty(),
        ));
    }

    /// A `--package` filter that does name the dependency still reports it.
    #[test]
    fn true_when_package_filter_names_the_dependency() {
        let analysis = analysis_with_one_outdated_unverified_dep();
        assert!(
            analysis.has_unverified_latest_check(&["serde".to_string()], &IgnoreRules::empty(),)
        );
    }

    /// Issue #1517 critique S4: an `[update].ignore` rule naming the dependency must exclude
    /// it from this abort-check too, regardless of the rule's `update_types` scope (a name-only
    /// match — see `has_unverified_latest_check`'s own doc for why it does not attempt
    /// `IgnoreRules::skip_reason`'s kind-scoped match here).
    #[test]
    fn false_when_an_ignore_rule_names_the_dependency() {
        let analysis = analysis_with_one_outdated_unverified_dep();
        let rules = IgnoreRules::new(
            vec![crate::config::IgnoreRule {
                name: "serde".to_string(),
                update_types: None,
            }],
            &StubFormatter::DEFAULT,
        );
        assert!(!analysis.has_unverified_latest_check(&[], &rules));
    }
}
