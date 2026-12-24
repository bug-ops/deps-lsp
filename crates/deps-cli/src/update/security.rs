//! `--security-only` planner: phase-B OSV re-verification, `recommended_fix()` targeting, the
//! native-form yank filter, and the three-outcome classification (#1120, spec 068 FR-008
//! through FR-015).

use deps_core::PackageKey;
use deps_core::policy_config::FetchTimeout;

use deps_core::edit::{
    FixTargetContext, UnplannableReason, VulnFixSkip, resolve_recommended_fix, resolve_verified_fix,
};
use deps_core::lsp_helpers::CommitRewrite;
use deps_core::lsp_helpers::{FixTargetAge, fix_target_age};
use deps_core::lsp_helpers::{FormattedDependency, RequirementGate, resolve_scan_outcome};
use deps_core::osv::{OsvClient, OsvId, ScanOutcome};
use deps_core::{Ecosystem, IndirectVersion};

use crate::analyze::ManifestAnalysis;
use crate::update::ignore::IgnoreRules;
use crate::update::{
    CurrentVersion, HeldEdit, Outcome, PlannedUpdateItem, UnfixableReason, UpdatePlan, is_requested,
};

/// Plans the `--security-only` update set.
///
/// Every OSV-`Vulnerable` dependency, targeting `recommended_fix()`, independently
/// re-verified against OSV before being classified
/// `Applied`/`RequiresLockfileUpdate`/`Unfixable`.
///
/// `ignore_rules` is consulted only for **reporting** which rule was overridden (FR-008) —
/// never to suppress a candidate; pass [`IgnoreRules::empty`] when no `--config` was given,
/// same as the default planner.
///
/// `freshness` never changes a fix target (it comes from the advisory); it only records, on each
/// `RequiresLockfileUpdate` item, which versions the cooldown holds, so a lock file
/// regeneration does not settle on one of them.
///
/// # Examples
///
/// With no OSV scan having run (`analysis.vulnerabilities` is `None` — `--security-only` was
/// combined with `network.offline`/`vulnerabilities_enabled = false`, or simply never
/// executed against this manifest), this returns an empty plan without ever touching `osv`,
/// so this example runs deterministically with no network access:
///
/// ```
/// use deps_cli::analyze::ManifestAnalysis;
/// use deps_cli::update::ignore::IgnoreRules;
/// use deps_cli::update::security::plan_security_updates;
/// use deps_core::osv::OsvClient;
/// use deps_core::policy_config::FetchTimeout;
/// use deps_core::{EcosystemId, HttpCache};
/// use deps_engine::test_util::TestTier3Ecosystem;
/// use std::collections::{HashMap, HashSet};
/// use std::sync::Arc;
///
/// # #[tokio::main]
/// # async fn main() {
/// let ecosystem = TestTier3Ecosystem::returning(vec![]);
/// let osv = OsvClient::new(Arc::new(HttpCache::new()));
///
/// let analysis = ManifestAnalysis {
///     parse_result: deps_core::test_util::stub_document(deps_core::test_util::stub_parse_result(0)),
///     uri: deps_core::test_util::test_uri("/test/pubspec.yaml"),
///     now: deps_core::PublishTime::now(),
///     ecosystem_id: EcosystemId::Dart,
///     cached_versions: HashMap::new(),
///     resolved_versions: HashMap::new(),
///     resolved_version_candidates: HashMap::new(),
///     outcomes: deps_core::lsp_helpers::DependencyOutcomes::new(),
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
/// let plan = plan_security_updates(
///     &analysis,
///     &ecosystem,
///     &osv,
///     &[],
///     &IgnoreRules::empty(),
///     deps_core::FreshnessSettings::default(),
///     FetchTimeout::try_from_secs(30).unwrap(),
/// )
/// .await;
///
/// assert!(plan.items.is_empty());
/// # }
/// ```
pub async fn plan_security_updates(
    analysis: &ManifestAnalysis,
    ecosystem: &dyn Ecosystem,
    osv: &OsvClient,
    package_filter: &[String],
    ignore_rules: &IgnoreRules,
    freshness: deps_core::FreshnessSettings,
    fetch_timeout: FetchTimeout,
) -> UpdatePlan {
    let formatter = ecosystem.formatter();
    let ecosystem_id = analysis.ecosystem_id;

    let Some(vulnerabilities) = analysis.vulnerabilities.as_ref() else {
        return UpdatePlan::default();
    };

    let vulnerable_keys: Vec<deps_core::osv::VulnKey> = vulnerabilities
        .iter()
        .filter(|(_, outcome)| matches!(outcome, ScanOutcome::Vulnerable(_)))
        .map(|(key, _)| key.clone())
        .collect();
    if vulnerable_keys.is_empty() {
        return UpdatePlan::default();
    }

    let (targets, _skipped) = deps_engine::classify::osv::build_scan_targets(
        analysis.parse_result.as_ref(),
        &analysis.resolved_versions,
        &analysis.resolved_version_candidates,
    );
    let osv_name_by_key = deps_engine::classify::osv::osv_name_by_key(&targets);

    // Issue #1517 (former FR-009 hazard, now dissolved): `deps-cli` runs its own phase-B.1
    // "latest" check (`analyze_manifest`'s `latest_check`), so — unlike before, when this map
    // was deliberately left empty — the CLI now has a real `LatestStatusMap` to pass here,
    // the same shared source of truth `deps-lsp` commits to `DocumentState.signals`. `None`
    // (vulnerabilities checking disabled, or offline) degrades to an empty map, which
    // `collect_fix_target_resolutions` already treats as "nothing to reuse, always live-check"
    // — never a silently-suppressed fix.
    let vuln_key_by_range = analysis.parse_result.vulnerability_keys(
        &analysis.resolved_versions,
        Some(&analysis.resolved_version_candidates),
    );

    let candidate_tags = deps_engine::classify::osv::candidate_tag_sources(
        analysis.parse_result.as_ref(),
        &vuln_key_by_range,
    );

    let fix_target_registry = deps_engine::classify::osv::fix_target_registry(
        analysis.parse_result.as_ref(),
        &vuln_key_by_range,
        &analysis.cached_versions,
    );

    static EMPTY_LATEST_STATUS: std::sync::LazyLock<deps_core::osv::LatestStatusMap> =
        std::sync::LazyLock::new(deps_core::osv::LatestStatusMap::new);
    let latest_status = analysis
        .latest_status
        .as_ref()
        .unwrap_or(&EMPTY_LATEST_STATUS);
    let (resolved, live_check_candidates) =
        deps_engine::classify::osv::collect_fix_target_resolutions(
            vulnerabilities,
            &vulnerable_keys,
            &osv_name_by_key,
            latest_status,
            &candidate_tags,
            formatter,
            &fix_target_registry,
        );

    let mut vulnerabilities = vulnerabilities.clone();
    for (key, status) in resolved {
        if let Some(ScanOutcome::Vulnerable(dv)) = vulnerabilities.get_mut(&key) {
            dv.fix_target_status = status;
        }
    }
    if !live_check_candidates.is_empty() {
        let timeout = fetch_timeout
            .as_duration()
            .min(deps_core::policy_config::FETCH_TIMEOUT_CEILING);
        let statuses = osv
            .check_candidates(ecosystem_id, &live_check_candidates, timeout)
            .await;
        deps_engine::classify::osv::apply_live_fix_target_statuses(&mut vulnerabilities, statuses);
    }

    let mut items = Vec::new();
    let mut memo = deps_core::lsp_helpers::LockSelectionMemo::default();
    analysis
        .parse_result
        .for_each_formatted_dependency(&mut |bound| {
            let dep = bound.dependency();
            let key = PackageKey::new(dep.name(), formatter);
            let Some(ScanOutcome::Vulnerable(dv)) =
                resolve_scan_outcome(&vulnerabilities, dep, Some(&vuln_key_by_range), &key)
            else {
                return;
            };
            let current = security_current(bound, &key, analysis, ecosystem_id, &mut memo);
            if !is_requested(package_filter, key.normalized(), formatter) {
                items.push(skipped_not_requested(bound, current));
                return;
            }

            let latest = analysis.latest_status.as_ref().and_then(|map| {
                deps_core::lsp_helpers::resolve_latest_status(
                    map,
                    dep,
                    Some(&vuln_key_by_range),
                    &key,
                )
            });

            let mut item = classify_vulnerable_dependency(
                bound,
                dv,
                latest,
                &key,
                analysis,
                current,
                ignore_rules,
            );
            item = annotate_release_age(item, bound.dependency(), &key, analysis, freshness);
            if matches!(item.outcome, Outcome::RequiresLockfileUpdate { .. }) {
                item.lockfile_fix.affected = targets
                    .iter()
                    .find(|target| target.key.is_for_name(key.normalized()))
                    .and_then(|target| {
                        affected_ranges(dv, target.osv_name.name(), ecosystem_id.osv_ecosystem()?)
                    })
                    .unwrap_or_default();
            }
            if matches!(
                item.outcome,
                Outcome::RequiresLockfileUpdate { .. } | Outcome::Applied { .. }
            ) {
                item.lockfile_fix
                    .record_cooldown(analysis, &key, freshness, HeldEdit::Unfixable);
            }
            items.push(item);
        });

    UpdatePlan { items }
}

/// The affected ranges of every advisory in `dv`, for settling a lock-file-only fix.
///
/// `None` when the advisory list is truncated: a version cleared against part of the list proves
/// nothing, so the caller then captures no ranges and the fix is never cleared.
fn affected_ranges(
    dv: &deps_core::osv::DependencyVulnerabilities,
    package: &deps_core::osv::OsvPackageName,
    eco: deps_core::osv::OsvEcosystem,
) -> Option<Vec<deps_core::osv::AffectedRanges>> {
    dv.advisories.is_complete().then(|| {
        dv.advisories
            .items()
            .iter()
            .map(|advisory| advisory.affected_ranges_for(package, eco))
            .collect()
    })
}

/// Classifies one already-confirmed-`Vulnerable`, already-requested dependency into its
/// final [`PlannedUpdateItem`] — the pure, synchronous per-dependency decision the async
/// orchestration in [`plan_security_updates`] delegates to once `dv.fix_target_status` has
/// been resolved (live-checked or not). Split out specifically so this decision logic is
/// unit-testable without an `OsvClient`/network dependency (spec 068 S5) — `dv` is taken
/// pre-resolved rather than re-deriving its `fix_target_status` here.
#[expect(
    clippy::too_many_lines,
    reason = "one verdict decision tree over advisory and upgrade status"
)]
fn classify_vulnerable_dependency(
    bound: &dyn FormattedDependency<'_>,
    dv: &deps_core::osv::DependencyVulnerabilities,
    latest: Option<&deps_core::osv::UpgradeStatus>,
    key: &PackageKey,
    analysis: &ManifestAnalysis,
    current: CurrentVersion,
    ignore_rules: &IgnoreRules,
) -> PlannedUpdateItem {
    // M8: the resolved in-use version, not the declared requirement text, is what
    // `deps-cli check` and default mode both report as `current` — a security report must
    // show which version is actually vulnerable ("serde 1.0.1 -> 1.0.2"), not the declared
    // range ("serde 1 -> 1.0.2"), which hides that information.
    //
    // Code review finding 4: `security_current`'s fallback chain is *not* the same as default
    // mode's. Default mode's `collect_update_candidates` (`deps-core::edit`) falls straight
    // from an unresolved `resolve_in_use_version` to `CurrentVersion::Unknown` (rendered as
    // `""`), the honest "we don't know" value `CurrentVersion::update_kind_to` maps to
    // `UpdateKind::Unknown`, except for a concrete pin the registry never published, which
    // `CurrentVersion::from_planned` renders as `Declared` (#1833). This function instead falls
    // back to the declared requirement text of *any* shape (`CurrentVersion::Declared`) before
    // `Unknown`, deliberately: an empty `current` in a
    // vulnerability report ("serde  -> 1.0.2") reads as a rendering bug, and a
    // `--security-only` report's whole purpose is communicating exposure, so showing the
    // declared range ("serde 1 -> 1.0.2") when the exact in-use version can't be resolved is
    // strictly more useful here than it would be worth changing default mode's shared,
    // LSP-facing `current` semantics to match (which FR-001's byte-identical-`deps-lsp`
    // constraint rules out doing casually anyway).
    let dep = bound.dependency();
    let formatter = bound.formatter();
    let ignore_rule_overridden = ignore_override(ignore_rules, key.normalized());

    // Before any verdict on the fix target: nothing here would ever be written.
    // A hash pin goes on: its row names the verified fix version.
    if dep.rewrite_restriction() == Some(deps_core::RewriteRestriction::VersionSelector) {
        let advisory_ids: Vec<_> = dv
            .advisories
            .items()
            .iter()
            .map(|a| a.id().clone())
            .collect();
        return version_selector_item(dep, current, &advisory_ids, ignore_rule_overridden);
    }

    // FR-011: the two-signal, load-bearing `Unfixable` rule — `fetch_and_classify_package`
    // (`crates/deps-engine/src/classify/fetch.rs:605-825`) upholds the disjointness between
    // `fetch_failed` and a present `PackageVersions` entry by convention across a large
    // `match`, not by the type system, so both signals are checked explicitly: a future
    // refactor breaking that disjointness degrades to fail-closed here rather than silently
    // admitting a stale-but-present entry through the yank filter below. Deliberately
    // stricter than `deps-lsp` (`code_actions.rs:590-604`), which fails closed only on a
    // *timed-out* fetch and leaves a plain fetch failure unfiltered — the CLI's broader rule
    // is intentional (the safe direction) and must not be narrowed to match `deps-lsp`.
    let cached = analysis.cached_versions.get(key.normalized());
    if analysis.fetch_failed.contains(key.normalized()) || cached.is_none() {
        return unfixable_item(
            dep,
            current,
            UnfixableReason::FetchFailedOrAbsent,
            &[],
            ignore_rule_overridden,
        );
    }

    // #1350: `resolve_verified_fix` replaces this function's own copy of the
    // `recommended_fix -> osv_version_to_native -> is_safe_version_string ->
    // fix_target_is_verified` chain (`fix_target_is_verified` is `pub(crate)` in `deps-core`
    // again since this is its only remaining caller outside it). S1 fix: this must run
    // *before* the version_requirement/version_range/yanked checks below, exactly like the
    // pre-#1350 code did, so an unverified fix target is never misreported as
    // `RequiresLockfileUpdate`/`Unfixable(Yanked)` instead of `Unfixable(NoVerifiedFix)`.
    let fix_context = FixTargetContext::new(latest)
        .with_registry(cached)
        .with_declared(dep.version_requirement());
    let (fix, version_native) = match resolve_verified_fix(dv, fix_context, formatter) {
        Ok(pair) => pair,
        Err(_) => {
            // #1779: the live fix-target check already rejected a commit pin's fix version with
            // no release tag (its candidate tags cannot be resolved), so name that cause here
            // when a complete tag list proves it, instead of the generic no-verified-fix.
            if let Ok((fix, version_native)) = resolve_recommended_fix(dv, fix_context, formatter) {
                let target = deps_core::ConcreteVersion::new(version_native);
                if bound.commit_rewrite_for(&target) == CommitRewrite::NoReleaseTag {
                    return unfixable_item(
                        dep,
                        current,
                        UnfixableReason::NoReleaseTagForFix { target },
                        &fix.advisory_ids,
                        ignore_rule_overridden,
                    );
                }
            }
            return unfixable_item(
                dep,
                current,
                UnfixableReason::NoVerifiedFix,
                &[],
                ignore_rule_overridden,
            )
            .with_osv_sibling_match(sibling_match_note(dv, formatter));
        }
    };

    // After verification, which compares the advisory's own spelling.
    let version_native = bound
        .spell_fix_target(deps_core::ConcreteVersion::new(version_native))
        .into_string();

    // #2528: a go.work replacement has no declared version range, so it must be recognised
    // before the missing-range lock-file fallback below, which cannot change it.
    if dep.rewrite_restriction() == Some(deps_core::RewriteRestriction::WorkspaceReplacement) {
        return declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::WorkspaceReplacement,
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        );
    }

    // #2655: likewise, a central version has no range here and regenerating cannot move it.
    if dep.rewrite_restriction() == Some(deps_core::RewriteRestriction::CentralVersion) {
        return declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::NotSafelyEditable(
                crate::update::NotEditable::CentralVersion,
            ),
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        );
    }

    // C1 (critic finding, FR-010): a `Vulnerable` dependency with no declared
    // `version_requirement()` at all (a Cargo workspace-inherited dependency, a git/path
    // dependency whose manifest line carries no version) or no `version_range()` has nothing to
    // rewrite, never a silent `continue` that would let the run exit 0 with a known-vulnerable
    // dependency neither remediated nor reported.
    let Some((version_req, version_range)) = dep.version_requirement().zip(dep.version_range())
    else {
        // #2582: the value behind an unresolved property is unknown and usually a fixed version,
        // so report the definition to edit.
        if dep.indirect_version() == Some(IndirectVersion::Property) {
            return declined_fix_item(
                dep,
                current,
                crate::update::SkipReason::NotSafelyEditable(
                    crate::update::NotEditable::Unplannable(UnplannableReason::NonLiteralSpan),
                ),
                &version_native,
                fix.advisory_ids,
                ignore_rule_overridden,
            );
        }
        return requires_lockfile_update_item(
            dep,
            current,
            deps_core::ConcreteVersion::new(version_native),
            analysis.ecosystem_id,
            &fix.advisory_ids,
            ignore_rule_overridden,
        );
    };

    // FR-012: native-form comparison — comparing OSV's wire-form version directly against
    // `PackageVersions::yanked` would silently never match for an ecosystem whose OSV and
    // native spellings diverge (PyPI, Maven, NuGet). `reports_yanked() == false` ecosystems
    // structurally never populate `yanked` at all (`fetch.rs:617-629`), so this filter is
    // inert — not converted to `Unfixable` — for them, matching `deps-lsp`'s own documented
    // fail-open (FR-013).
    let yanked = cached.is_some_and(|pv| {
        pv.yanked
            .iter()
            .any(|(v, status)| v.as_str() == version_native && status.blocks_resolution())
    });
    if yanked {
        return unfixable_item(
            dep,
            current,
            UnfixableReason::Yanked {
                target: deps_core::ConcreteVersion::new(version_native),
            },
            &fix.advisory_ids,
            ignore_rule_overridden,
        );
    }

    // #1350 code review: `plan_verified_fix`, not `plan_vulnerability_fix` — this function
    // already resolved and verified the fix above via `resolve_verified_fix`, so calling the
    // higher-level `plan_vulnerability_fix` here would re-run that same resolve-and-verify
    // chain a second time per dependency for no reason.
    match bound.plan_verified_fix(version_range, version_req.as_str(), &version_native) {
        // FR-014: `--security-only`'s fix target comes from the advisory, never a
        // GOSSIP-filtered registry `latest` (issue #1521 item 1) — `gossip_excluded_version`
        // and `cooldown_fallback` both stay `None` (PlannedUpdateItem::new's defaults).
        Ok(planned) => {
            // #2566: writing over a reference would detach the declaration from its definition.
            if let Some(reason) = dep.indirect_version().and_then(unwritable_spelling) {
                return declined_fix_item(
                    dep,
                    current,
                    crate::update::SkipReason::NotSafelyEditable(
                        crate::update::NotEditable::Unplannable(reason),
                    ),
                    &version_native,
                    fix.advisory_ids,
                    ignore_rule_overridden,
                );
            }
            let target = deps_core::ConcreteVersion::new(version_native);
            PlannedUpdateItem::new(
                dep.name().as_str().to_string(),
                current,
                Outcome::Applied {
                    edit: planned.edit,
                    target,
                },
                fix.advisory_ids,
                ignore_rule_overridden,
                None,
                None,
            )
            .with_dependency_kind(dep.kind())
        }
        // #1344/#1350: `RequirementAlreadyResolves` (the declared requirement already resolves
        // forward to the fix target — see `bounded_requirement_already_resolves_to`'s and
        // `NuGetFormatter`'s doc for why this is not simply "the requirement admits the fix")
        // reads as "nothing to rewrite here" — note this runs after the FR-012 yanked filter
        // above, so a requirement that already resolves forward but whose fix target is yanked
        // was already reported `Unfixable(Yanked)` and never reaches this match.
        Err(VulnFixSkip::RequirementAlreadyResolves) => requires_lockfile_update_item(
            dep,
            current,
            deps_core::ConcreteVersion::new(version_native),
            analysis.ecosystem_id,
            &fix.advisory_ids,
            ignore_rule_overridden,
        ),
        // #1566 S1: `NoOpRewrite` here no longer safely implies "the literal already reads as
        // the fix." `plan_verified_fix` only reaches `NoOpRewrite` after
        // `bounded_requirement_already_resolves_to` has already returned `false` above, so the
        // historical assumption — no `compile_bounded_requirement` comparator exists (e.g. GitHub
        // Actions/GitLab CI tag pins), and the declared literal already spells the fix text — no
        // longer holds once a formatter deliberately echoes `current` back unchanged for a shape
        // it has no safe single-value rewrite for (Cargo's compound requirements, #1566).
        //
        // A decisive matcher verdict (`Some(_)`) with `already_resolves_to == false` means the
        // requirement does not resolve to the fix: either it excludes it (`Some(false)`) or the
        // ecosystem resolves below it (NuGet bounded ranges resolve to their lower bound,
        // #2101), so a lock-only update cannot help. An indeterminate matcher (`None`, e.g.
        // `Pep440Matcher` on an unparseable comparison) or no matcher keeps the legacy "assume
        // already fixed" reading.
        Err(VulnFixSkip::NoOpRewrite) => {
            let fix_concrete = deps_core::ConcreteVersion::new(version_native.as_str());
            let decisive_verdict = formatter
                .compile_requirement(version_req)
                .is_some_and(|matcher| matcher.matches(&fix_concrete).is_some());
            if decisive_verdict {
                unfixable_item(
                    dep,
                    current,
                    UnfixableReason::UnsupportedRequirementShape {
                        target: fix_concrete,
                    },
                    &fix.advisory_ids,
                    ignore_rule_overridden,
                )
            } else {
                requires_lockfile_update_item(
                    dep,
                    current,
                    fix_concrete,
                    analysis.ecosystem_id,
                    &fix.advisory_ids,
                    ignore_rule_overridden,
                )
            }
        }
        // #1578 S1: an oversized requirement is a size-based fail-closed guard, never a
        // confirmed exclusion; reported as `OversizedRequirement` rather than
        // `UnsupportedRequirementShape`, whose doc/message both assert confirmation.
        Err(VulnFixSkip::OversizedRequirement) => unfixable_item(
            dep,
            current,
            UnfixableReason::OversizedRequirement {
                target: deps_core::ConcreteVersion::new(version_native.as_str()),
            },
            &fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::MultipleConstraints) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::NotSafelyEditable(
                crate::update::NotEditable::MultipleConstraints,
            ),
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::VersionSelector) => {
            version_selector_item(dep, current, &fix.advisory_ids, ignore_rule_overridden)
        }
        Err(VulnFixSkip::ReplacementPin) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::ReplacementPin,
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::WorkspaceReplacement) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::WorkspaceReplacement,
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::CalledPathMissing) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::NotSafelyEditable(
                crate::update::NotEditable::CalledPathMissing,
            ),
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::UnrecognisedRequirement) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                UnplannableReason::UnrecognisedRequirement,
            )),
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::HashPinned) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::NotSafelyEditable(crate::update::NotEditable::HashPinned),
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::InlineAlias) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::NotSafelyEditable(crate::update::NotEditable::InlineAlias),
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::VersionElsewhere) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::NotSafelyEditable(
                crate::update::NotEditable::VersionElsewhere,
            ),
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::CentralVersion) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::NotSafelyEditable(
                crate::update::NotEditable::CentralVersion,
            ),
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        Err(VulnFixSkip::PeerRange) => declined_fix_item(
            dep,
            current,
            crate::update::SkipReason::PeerRange,
            &version_native,
            fix.advisory_ids,
            ignore_rule_overridden,
        ),
        // #1779: a commit pin whose fix version has no release tag in a complete tag list is
        // never a lockfile-only update — the requirement does not already admit the fix.
        Err(VulnFixSkip::NoReleaseTagForFix) => unfixable_item(
            dep,
            current,
            UnfixableReason::NoReleaseTagForFix {
                target: deps_core::ConcreteVersion::new(version_native.as_str()),
            },
            &fix.advisory_ids,
            ignore_rule_overridden,
        ),
        // #1370: `UnresolvedPlaceholder` joins the `NoVerifiedFix` bucket, not the
        // `RequirementAlreadyResolves`/`NoOpRewrite` one above — "requires lockfile update"
        // implies the manifest requirement already admits the fix target, which is not known
        // (and can never be, statically) for an unexpanded placeholder.
        Err(
            VulnFixSkip::UnverifiedTarget
            | VulnFixSkip::NoRecommendedFix
            | VulnFixSkip::UnsafeVersion
            | VulnFixSkip::UnresolvedPlaceholder,
        ) => unfixable_item(
            dep,
            current,
            UnfixableReason::NoVerifiedFix,
            &[],
            ignore_rule_overridden,
        )
        .with_osv_sibling_match(sibling_match_note(dv, formatter)),
    }
}

/// Why a fix must not be written over a version spelled as `indirect`, matching the reason the
/// default planner reports for the same declaration. An alias specifier keeps the version itself
/// in the version range, so it stays writable.
const fn unwritable_spelling(indirect: IndirectVersion) -> Option<UnplannableReason> {
    match indirect {
        IndirectVersion::Property => Some(UnplannableReason::NonLiteralSpan),
        IndirectVersion::CharacterReferences => Some(UnplannableReason::EntityEncodedLiteral),
        IndirectVersion::Alias => None,
    }
}

/// An item whose verified fix exists but that a bulk writer leaves for a manual edit.
fn declined_fix_item(
    dep: &dyn deps_core::Dependency,
    current: CurrentVersion,
    reason: crate::update::SkipReason,
    version_native: &str,
    advisory_ids: Vec<OsvId>,
    ignore_rule_overridden: crate::update::IgnoreRuleOverride,
) -> PlannedUpdateItem {
    PlannedUpdateItem::new(
        dep.name().as_str().to_string(),
        current,
        Outcome::Skipped {
            reason,
            target: Some(deps_core::ConcreteVersion::new(version_native)),
        },
        advisory_ids,
        ignore_rule_overridden,
        None,
        None,
    )
    .with_dependency_kind(dep.kind())
}

/// Attaches the release-age note to an `Applied` item; no other outcome writes a version.
fn annotate_release_age(
    item: PlannedUpdateItem,
    dep: &dyn deps_core::Dependency,
    key: &PackageKey,
    analysis: &ManifestAnalysis,
    freshness: deps_core::FreshnessSettings,
) -> PlannedUpdateItem {
    let Outcome::Applied { target, .. } = &item.outcome else {
        return item;
    };
    let note = release_age_note_of(dep, key, analysis, target, freshness);
    item.with_release_age_note(note)
}

/// What to say about the release age of the fix `target`, matching the editor quick fix.
///
/// `--security-only` never lets a window change the fix target; the note only tells the user the
/// written version is younger than a window accepts, or that its age could not be checked.
fn release_age_note_of(
    dep: &dyn deps_core::Dependency,
    key: &PackageKey,
    analysis: &ManifestAnalysis,
    target: &deps_core::ConcreteVersion,
    freshness: deps_core::FreshnessSettings,
) -> Option<super::ReleaseAgeNote> {
    let version_data = analysis.version_data();
    match fix_target_age(dep, key, &version_data, target, freshness)? {
        FixTargetAge::InsideNativeWindow { cooldown, hold } => {
            Some(super::ReleaseAgeNote::Held { cooldown, hold })
        }
        FixTargetAge::PublishTimeUnchecked => Some(super::ReleaseAgeNote::PublishTimeUnknown),
        FixTargetAge::InsideCooldown { published_at } => {
            Some(super::ReleaseAgeNote::InsideCooldown {
                published_age_secs: published_at
                    .map(|published_at| published_at.age_secs_from(analysis.now)),
            })
        }
    }
}

/// The note naming the sibling release tags `dv`'s verdict holds through, when it holds through
/// them alone.
fn sibling_match_note(
    dv: &deps_core::osv::DependencyVulnerabilities,
    formatter: &dyn deps_core::lsp_helpers::EcosystemFormatter,
) -> Option<deps_core::lsp_helpers::SiblingMatchNote> {
    dv.sibling_only_tags()
        .as_ref()
        .map(|tags| deps_core::lsp_helpers::SiblingMatchNote::new(formatter, tags))
}

/// `--security-only`'s `current` resolution (M8/code-review finding 4): the resolved in-use
/// version when one exists, else the declared requirement text, else [`CurrentVersion::Unknown`]
/// — see [`classify_vulnerable_dependency`]'s doc for why this differs from default mode's
/// [`deps_core::edit::collect_update_candidates`], which never falls back to the declared text.
fn security_current(
    bound: &dyn FormattedDependency<'_>,
    key: &PackageKey,
    analysis: &ManifestAnalysis,
    ecosystem_id: deps_core::EcosystemId,
    memo: &mut deps_core::lsp_helpers::LockSelectionMemo,
) -> CurrentVersion {
    bound
        .resolve_in_use_versions_memoized(
            key,
            &analysis.resolved_versions,
            Some(&analysis.resolved_version_candidates),
            ecosystem_id,
            memo,
        )
        .map(deps_core::lsp_helpers::InUseVersions::into_primary)
        .map(CurrentVersion::Resolved)
        .or_else(|| {
            bound
                .dependency()
                .version_requirement()
                .cloned()
                .map(CurrentVersion::Declared)
        })
        .unwrap_or(CurrentVersion::Unknown)
}

/// Whether a `[update].ignore` rule matches this dependency, purely for the FR-008 override
/// report — never for suppression in `--security-only` mode.
fn ignore_override(
    ignore_rules: &IgnoreRules,
    normalized_name: &deps_core::NormalizedName,
) -> crate::update::IgnoreRuleOverride {
    if ignore_rules.matches_name(normalized_name) {
        crate::update::IgnoreRuleOverride::Overridden
    } else {
        crate::update::IgnoreRuleOverride::NotOverridden
    }
}

fn skipped_not_requested(
    bound: &dyn FormattedDependency<'_>,
    current: CurrentVersion,
) -> PlannedUpdateItem {
    PlannedUpdateItem::new(
        bound.dependency().name().as_str().to_string(),
        current,
        Outcome::Skipped {
            reason: crate::update::SkipReason::NotRequested,
            target: None,
        },
        Vec::new(),
        crate::update::IgnoreRuleOverride::NotOverridden,
        None,
        None,
    )
    .with_dependency_kind(bound.dependency().kind())
}

fn version_selector_item(
    dep: &dyn deps_core::Dependency,
    current: CurrentVersion,
    advisory_ids: &[OsvId],
    ignore_rule_overridden: crate::update::IgnoreRuleOverride,
) -> PlannedUpdateItem {
    PlannedUpdateItem::new(
        dep.name().as_str().to_string(),
        current,
        Outcome::Skipped {
            reason: crate::update::SkipReason::VersionSelector,
            target: None,
        },
        advisory_ids.to_vec(),
        ignore_rule_overridden,
        None,
        None,
    )
    .with_dependency_kind(dep.kind())
}

fn unfixable_item(
    dep: &dyn deps_core::Dependency,
    current: CurrentVersion,
    reason: UnfixableReason,
    advisory_ids: &[OsvId],
    ignore_rule_overridden: crate::update::IgnoreRuleOverride,
) -> PlannedUpdateItem {
    PlannedUpdateItem::new(
        dep.name().as_str().to_string(),
        current,
        Outcome::Unfixable(reason),
        advisory_ids.to_vec(),
        ignore_rule_overridden,
        None,
        None,
    )
    .with_dependency_kind(dep.kind())
}

fn requires_lockfile_update_item(
    dep: &dyn deps_core::Dependency,
    current: CurrentVersion,
    target: deps_core::ConcreteVersion,
    ecosystem: deps_core::EcosystemId,
    advisory_ids: &[OsvId],
    ignore_rule_overridden: crate::update::IgnoreRuleOverride,
) -> PlannedUpdateItem {
    PlannedUpdateItem::new(
        dep.name().as_str().to_string(),
        current,
        Outcome::RequiresLockfileUpdate { target, ecosystem },
        advisory_ids.to_vec(),
        ignore_rule_overridden,
        None,
        None,
    )
    .with_dependency_kind(dep.kind())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IgnoreRule;
    use crate::update::cooldown_held_versions;
    use deps_core::licenses::LicensePolicy;
    use deps_core::lsp_helpers::RecognisedRequirement;
    use deps_core::lsp_helpers::{
        DependencyFormatter, DiagnosticMessages, DiagnosticPolicy, MAX_REQUIREMENT_LEN, OsvNaming,
        PackageNaming, PackageRendering, RequirementMatcher, RequirementResolution, SourcePolicy,
    };
    use deps_core::osv::{Advisory, Capped, OsvVersion, UpgradeStatus, VulnSeverity};
    use deps_core::parser::DependencySource;
    use deps_core::position::{Position, Range};
    use deps_core::test_util::stub_document_with;
    use deps_core::{
        CachedVersionsMap, ConcreteVersion, Dependency, EcosystemId, NormalizedName, PackageName,
        PackageVersions, ParseResult, RemovalStatus, TypedParseResult, VersionReq,
    };
    use std::assert_matches;
    use std::collections::{HashMap, HashSet};

    struct MockDep {
        name: PackageName,
        version_req: Option<VersionReq>,
        version_range: Option<Range>,
        restriction: Option<deps_core::RewriteRestriction>,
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
            self.version_req.as_ref()
        }
        fn version_range(&self) -> Option<Range> {
            self.version_range
        }
        fn source(&self) -> DependencySource {
            DependencySource::Registry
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

    fn mock_parse(dep: MockDep) -> MockParseResult {
        MockParseResult {
            deps: vec![dep],
            uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
        }
    }

    /// Runs [`classify_vulnerable_dependency`] over the single dependency of `parse`, bound to
    /// `formatter` through a stub document (the dependency is only valid inside the visitor).
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the argument list of the production function it wraps"
    )]
    fn classify<P, F>(
        parse: P,
        dv: &deps_core::osv::DependencyVulnerabilities,
        latest: Option<&deps_core::osv::UpgradeStatus>,
        key: &PackageKey,
        analysis: &ManifestAnalysis,
        formatter: F,
        ecosystem_id: EcosystemId,
        ignore_rules: &IgnoreRules,
    ) -> PlannedUpdateItem
    where
        P: TypedParseResult + 'static,
        F: DependencyFormatter<Dep = P::Dep>,
    {
        let document = stub_document_with(parse, formatter, ecosystem_id);
        let mut item = None;
        document.for_each_formatted_dependency(&mut |bound| {
            let current = security_current(
                bound,
                key,
                analysis,
                ecosystem_id,
                &mut deps_core::lsp_helpers::LockSelectionMemo::default(),
            );
            item = Some(classify_vulnerable_dependency(
                bound,
                dv,
                latest,
                key,
                analysis,
                current,
                ignore_rules,
            ));
        });
        item.expect("the fixture holds exactly one dependency")
    }

    /// [`classify`] over an already-built single-dependency document, with no `latest` verdict
    /// and no ignore rules.
    fn classify_bound(
        document: &dyn deps_core::ParsedManifest,
        dv: &deps_core::osv::DependencyVulnerabilities,
        analysis: &ManifestAnalysis,
        package: &str,
        ecosystem_id: EcosystemId,
    ) -> PlannedUpdateItem {
        let key = deps_core::test_util::package_key(package);
        let mut item = None;
        document.for_each_formatted_dependency(&mut |bound| {
            let current = security_current(
                bound,
                &key,
                analysis,
                ecosystem_id,
                &mut deps_core::lsp_helpers::LockSelectionMemo::default(),
            );
            item = Some(classify_vulnerable_dependency(
                bound,
                dv,
                None,
                &key,
                analysis,
                current,
                &IgnoreRules::empty(),
            ));
        });
        item.expect("the fixture holds exactly one dependency")
    }

    fn real_cargo_parse(name: &str, req: &str) -> deps_engine::setup::CargoParseResult {
        let manifest = format!("[dependencies]\n{name} = \"{req}\"\n");
        deps_engine::setup::parse_cargo_toml(
            &manifest,
            &deps_core::test_util::test_uri("/test/Cargo.toml"),
        )
        .expect("valid manifest")
    }

    fn dep(name: &str, req: &str) -> MockDep {
        MockDep {
            restriction: None,
            name: PackageName::new(name),
            version_req: Some(VersionReq::new(req)),
            version_range: Some(Range::new(
                Position::new(0, 9),
                Position::new(0, 9 + req.len() as u32),
            )),
        }
    }

    /// A fixed-answer [`RequirementMatcher`] — the test controls whether `compile_bounded_requirement`
    /// reports the declared requirement as already admitting the fix target, independent of
    /// real semver semantics (deps-cli has no `semver` dependency of its own to build a real
    /// one with).
    struct FixedMatcher(bool);
    impl RequirementMatcher for FixedMatcher {
        fn matches(&self, _version: &deps_core::ConcreteVersion) -> Option<bool> {
            Some(self.0)
        }

        fn strict_prerelease_exclusion(&self) -> bool {
            false
        }
    }

    /// A formatter with a `compile_bounded_requirement` override (like 12 of the 14 real ecosystems),
    /// whose verdict is fixed per test rather than computed from a real requirement grammar.
    struct TestFormatter {
        requirement_already_admits_fix: bool,
        osv_native_differs: bool,
    }
    impl PackageNaming for TestFormatter {}
    impl PackageRendering for TestFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
    }
    impl RequirementResolution for TestFormatter {
        fn compile_bounded_requirement(
            &self,
            _requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn RequirementMatcher>> {
            Some(Box::new(FixedMatcher(self.requirement_already_admits_fix)))
        }
    }
    impl DiagnosticMessages for TestFormatter {}
    impl DiagnosticPolicy for TestFormatter {}
    impl SourcePolicy for TestFormatter {}
    impl DependencyFormatter for TestFormatter {
        type Dep = MockDep;
    }
    impl OsvNaming for TestFormatter {
        fn osv_version_to_native(
            &self,
            version: &deps_core::osv::OsvVersion,
        ) -> deps_core::ConcreteVersion {
            // SC-005: simulates an ecosystem whose OSV and native version spellings diverge
            // (PyPI/Maven/NuGet) — prefixes with "v" so a yank-filter test can prove the
            // comparison goes through this conversion, not the raw OSV wire form.
            let version = version.as_str();
            if self.osv_native_differs {
                deps_core::ConcreteVersion::new(format!("v{version}"))
            } else {
                deps_core::ConcreteVersion::new(version)
            }
        }
    }

    /// #1566 S1: simulates an ecosystem formatter (like Cargo's compound comma-separated
    /// requirement handling) whose `compile_bounded_requirement` comparator has already confirmed the
    /// fix target is NOT admitted, yet whose `format_version_replacing` deliberately echoes
    /// `current` back unchanged because no single-value rewrite preserves the requirement
    /// shape's semantics.
    struct UnsupportedShapeFormatter;
    impl PackageNaming for UnsupportedShapeFormatter {}
    impl PackageRendering for UnsupportedShapeFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
        fn format_version_replacing(
            &self,
            _version: &deps_core::ConcreteVersion,
            current: RecognisedRequirement<'_>,
        ) -> String {
            current.as_str().to_string()
        }
    }
    impl RequirementResolution for UnsupportedShapeFormatter {
        fn compile_bounded_requirement(
            &self,
            _requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn RequirementMatcher>> {
            Some(Box::new(FixedMatcher(false)))
        }
    }
    impl DiagnosticMessages for UnsupportedShapeFormatter {}
    impl DiagnosticPolicy for UnsupportedShapeFormatter {}
    impl SourcePolicy for UnsupportedShapeFormatter {}
    impl OsvNaming for UnsupportedShapeFormatter {}
    impl DependencyFormatter for UnsupportedShapeFormatter {
        type Dep = MockDep;
    }

    /// A commit-pin formatter (like GitHub Actions/GitLab CI SHA pins): echoes the declared
    /// literal back, has no requirement matcher, and reports a fixed [`CommitRewrite`] verdict.
    struct CommitPinFormatter(deps_core::lsp_helpers::CommitRewrite);
    impl PackageNaming for CommitPinFormatter {}
    impl PackageRendering for CommitPinFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
        fn format_version_replacing(
            &self,
            _version: &deps_core::ConcreteVersion,
            current: RecognisedRequirement<'_>,
        ) -> String {
            current.as_str().to_string()
        }
    }
    impl RequirementResolution for CommitPinFormatter {
        fn compile_bounded_requirement(
            &self,
            _requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn RequirementMatcher>> {
            None
        }
    }
    impl DiagnosticMessages for CommitPinFormatter {}
    impl DiagnosticPolicy for CommitPinFormatter {}
    impl SourcePolicy for CommitPinFormatter {}
    impl OsvNaming for CommitPinFormatter {}
    impl DependencyFormatter for CommitPinFormatter {
        type Dep = MockDep;

        fn commit_rewrite_for(
            &self,
            _dep: &MockDep,
            _version: &deps_core::ConcreteVersion,
        ) -> deps_core::lsp_helpers::CommitRewrite {
            self.0
        }
    }

    /// Mirrors `NuGetFormatter::bounded_requirement_already_resolves_to` for a bounded range —
    /// the raw matcher admits the fix (`Some(true)`), but the ecosystem resolves to the lower
    /// bound and reports `false` (#2101). `format_version_replacing` echoes `current` back
    /// unchanged, so `plan_verified_fix` reaches `NoOpRewrite`.
    struct BoundedRangeLikeFormatter;
    impl PackageNaming for BoundedRangeLikeFormatter {}
    impl PackageRendering for BoundedRangeLikeFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
        fn format_version_replacing(
            &self,
            _version: &deps_core::ConcreteVersion,
            current: RecognisedRequirement<'_>,
        ) -> String {
            current.as_str().to_string()
        }
    }
    impl RequirementResolution for BoundedRangeLikeFormatter {
        fn compile_bounded_requirement(
            &self,
            _requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn RequirementMatcher>> {
            Some(Box::new(FixedMatcher(true)))
        }
        fn bounded_requirement_already_resolves_to(
            &self,
            _requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
            _target: &deps_core::ConcreteVersion,
        ) -> bool {
            false
        }
    }
    impl DiagnosticMessages for BoundedRangeLikeFormatter {}
    impl DiagnosticPolicy for BoundedRangeLikeFormatter {}
    impl SourcePolicy for BoundedRangeLikeFormatter {}
    impl OsvNaming for BoundedRangeLikeFormatter {}
    impl DependencyFormatter for BoundedRangeLikeFormatter {
        type Dep = MockDep;
    }

    /// A matcher that cannot decide — mirrors `Pep440Matcher::matches` returning `None` when
    /// the compared version fails to parse, rather than a confirmed `Some(false)`.
    struct IndeterminateMatcher;
    impl RequirementMatcher for IndeterminateMatcher {
        fn matches(&self, _version: &deps_core::ConcreteVersion) -> Option<bool> {
            None
        }
        fn strict_prerelease_exclusion(&self) -> bool {
            false
        }
    }

    /// Code review regression (S1 fix): a matcher exists but returns `None` (indeterminate),
    /// never `Some(false)` (confirmed excluded) — must not be treated the same as a confirmed
    /// exclusion. `format_version_replacing` echoes `current` back unchanged so `plan_verified_fix`
    /// reaches `NoOpRewrite`.
    struct IndeterminateFormatter;
    impl PackageNaming for IndeterminateFormatter {}
    impl PackageRendering for IndeterminateFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
        fn format_version_replacing(
            &self,
            _version: &deps_core::ConcreteVersion,
            current: RecognisedRequirement<'_>,
        ) -> String {
            current.as_str().to_string()
        }
    }
    impl RequirementResolution for IndeterminateFormatter {
        fn compile_bounded_requirement(
            &self,
            _requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn RequirementMatcher>> {
            Some(Box::new(IndeterminateMatcher))
        }
    }
    impl DiagnosticMessages for IndeterminateFormatter {}
    impl DiagnosticPolicy for IndeterminateFormatter {}
    impl SourcePolicy for IndeterminateFormatter {}
    impl OsvNaming for IndeterminateFormatter {}
    impl DependencyFormatter for IndeterminateFormatter {
        type Dep = MockDep;
    }

    /// Issue #1578: echoes `current` back unchanged but panics if `compile_bounded_requirement`
    /// is ever called — proves `plan_verified_fix`'s `OversizedRequirement` skip
    /// short-circuits before reaching it, rather than merely happening to also produce the
    /// right outcome.
    struct PanicsIfCompiledFormatter;
    impl PackageNaming for PanicsIfCompiledFormatter {}
    impl PackageRendering for PanicsIfCompiledFormatter {
        fn format_version_for_text_edit(&self, v: &deps_core::ConcreteVersion) -> String {
            v.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
        fn format_version_replacing(
            &self,
            _version: &deps_core::ConcreteVersion,
            current: RecognisedRequirement<'_>,
        ) -> String {
            current.as_str().to_string()
        }
    }
    impl RequirementResolution for PanicsIfCompiledFormatter {
        fn compile_bounded_requirement(
            &self,
            _requirement: deps_core::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn RequirementMatcher>> {
            panic!(
                "compile_bounded_requirement must not be called for an oversized requirement (#1578)"
            );
        }
    }
    impl DiagnosticMessages for PanicsIfCompiledFormatter {}
    impl DiagnosticPolicy for PanicsIfCompiledFormatter {}
    impl SourcePolicy for PanicsIfCompiledFormatter {}
    impl OsvNaming for PanicsIfCompiledFormatter {}
    impl DependencyFormatter for PanicsIfCompiledFormatter {
        type Dep = MockDep;
    }

    /// A formatter with no `compile_bounded_requirement` override (like GitHub Actions/GitLab CI) —
    /// `plan_vulnerability_fix`'s own textual no-op guard is the only available signal.
    const NO_COMPILE_REQUIREMENT_FORMATTER: deps_core::test_util::StubFormatter =
        deps_core::test_util::StubFormatter::new().with_package_url_prefix("");

    fn advisory(id: &str, fixed_version: &str) -> std::sync::Arc<Advisory> {
        std::sync::Arc::new(
            Advisory::new(
                id.to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new(fixed_version)]),
        )
    }

    fn verified_dv(fixed_version: &str) -> deps_core::osv::DependencyVulnerabilities {
        deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("RUSTSEC-2024-0001", fixed_version)],
            1,
        ))
        .with_fix_target_status(UpgradeStatus::CandidateClean {
            version: ConcreteVersion::new(fixed_version),
        })
    }

    fn test_analysis(
        cached_versions: CachedVersionsMap,
        fetch_failed: HashSet<NormalizedName>,
    ) -> ManifestAnalysis {
        ManifestAnalysis {
            parse_result: deps_core::test_util::stub_document(
                deps_core::test_util::stub_parse_result(0),
            ),
            uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
            now: deps_core::PublishTime::now(),
            ecosystem_id: EcosystemId::Cargo,
            cached_versions,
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
            fetch_failed,
            registry_unreachable: false,
            license_fetch_incomplete: false,
            probe_report: deps_core::lsp_helpers::ProbeReport::default(),
        }
    }

    fn cached_with(name: &str, latest: &str) -> CachedVersionsMap {
        let mut map = HashMap::new();
        map.insert(
            NormalizedName::for_test(name),
            PackageVersions::latest_only(latest),
        );
        map
    }

    /// #2226: a version selector is explained and skipped, even when the fix would otherwise
    /// apply, and never fails the run.
    #[test]
    fn test_classify_version_selector_is_skipped_and_exit_neutral() {
        let mut dep = dep("serde", "0.9");
        dep.restriction = Some(deps_core::RewriteRestriction::VersionSelector);
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &verified_dv("1.0.2"),
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );

        assert_matches!(
            item.outcome,
            Outcome::Skipped {
                reason: crate::update::SkipReason::VersionSelector,
                target: None,
            }
        );
        assert!(!item.is_unresolved());
        assert_eq!(item.advisory_ids.len(), 1);
    }

    /// #2506: a verified fix for a requirement in an unrecognised syntax is skipped and the
    /// report says why.
    #[test]
    fn test_classify_unrecognised_requirement_is_skipped_with_its_reason() {
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let item = classify(
            mock_parse(dep("serde", "latest")),
            &verified_dv("1.0.2"),
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            TestFormatter {
                requirement_already_admits_fix: false,
                osv_native_differs: false,
            },
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );

        assert_matches!(
            item.outcome,
            Outcome::Skipped {
                reason: crate::update::SkipReason::NotSafelyEditable(
                    crate::update::NotEditable::Unplannable(
                        UnplannableReason::UnrecognisedRequirement
                    )
                ),
                target: Some(_),
            }
        );
        assert_eq!(
            item.reason(),
            "the declared requirement is in a syntax that is not recognised and is not rewritten: edit it by hand"
        );
    }

    /// #2528: a vulnerable go.work replacement whose requirement already resolves to the fix is
    /// not a lock file problem: it names go.work and the replaced version, never the lock file.
    #[test]
    fn test_classify_workspace_replacement_is_not_a_lockfile_update() {
        let mut dep = dep("serde", "1.0.1");
        dep.restriction = Some(deps_core::RewriteRestriction::WorkspaceReplacement);
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: true,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &verified_dv("1.0.2"),
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );

        assert_matches!(
            item.outcome,
            Outcome::Skipped {
                reason: crate::update::SkipReason::WorkspaceReplacement,
                target: Some(_),
            }
        );
        let reason = item.reason();
        assert!(reason.contains("go.work"), "{reason}");
        assert!(reason.contains("1.0.1"), "{reason}");
        assert!(!reason.contains("lock file update;"), "{reason}");
        assert!(item.is_unresolved());
    }

    #[test]
    fn test_classify_happy_path_is_applied() {
        let dep = dep("serde", "0.9");
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(item.outcome, Outcome::Applied { .. });
        assert_eq!(
            item.target(),
            Some(&deps_core::ConcreteVersion::from("1.0.2"))
        );
    }

    fn deprecated_4_18_0_cache() -> CachedVersionsMap {
        let available: std::sync::Arc<[ConcreteVersion]> = std::sync::Arc::from(vec![
            ConcreteVersion::new("4.18.1"),
            ConcreteVersion::new("4.18.0"),
        ]);
        let flagged: std::sync::Arc<[(ConcreteVersion, deps_core::RemovalStatus)]> =
            std::sync::Arc::from(vec![(
                ConcreteVersion::new("4.18.0"),
                deps_core::RemovalStatus::AdvisoryDeprecated,
            )]);
        HashMap::from([(
            NormalizedName::for_test("serde"),
            PackageVersions::new(ConcreteVersion::new("4.18.1"), available).with_yanked(flagged),
        )])
    }

    fn classify_serde(verified_target: &str) -> PlannedUpdateItem {
        let dep = dep("serde", "0.9");
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("RUSTSEC-2024-0001", "4.18.0")],
            1,
        ))
        .with_fix_target_status(UpgradeStatus::CandidateClean {
            version: ConcreteVersion::new(verified_target),
        });
        let analysis = test_analysis(deprecated_4_18_0_cache(), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        )
    }

    /// #1832: a fix target the registry marks deprecated is steered to the next release.
    #[test]
    fn test_classify_steers_past_a_deprecated_fix_target() {
        let item = classify_serde("4.18.1");
        assert_matches!(item.outcome, Outcome::Applied { .. });
        assert_eq!(
            item.target(),
            Some(&deps_core::ConcreteVersion::from("4.18.1"))
        );
    }

    /// #1832: a verification recorded for the deprecated version no longer matches the steered
    /// target, so the dependency fails closed rather than being reported fixed.
    #[test]
    fn test_classify_cache_skew_after_steering_fails_closed() {
        let item = classify_serde("4.18.0");
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix)
        );
    }

    /// C1 (critical): a `Vulnerable` dependency with no declared `version_requirement()` at
    /// all must be reported `RequiresLockfileUpdate`, never silently dropped.
    #[test]
    fn test_classify_no_version_requirement_is_requires_lockfile_update() {
        let dep = MockDep {
            restriction: None,
            name: PackageName::new("serde"),
            version_req: None,
            version_range: None,
        };
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(item.outcome, Outcome::RequiresLockfileUpdate { .. });
    }

    #[test]
    fn test_classify_no_version_range_is_requires_lockfile_update() {
        let dep = MockDep {
            restriction: None,
            name: PackageName::new("serde"),
            version_req: Some(VersionReq::new("1")),
            version_range: None,
        };
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(item.outcome, Outcome::RequiresLockfileUpdate { .. });
    }

    /// S1 (significant, US-003): a requirement the ecosystem's own comparator confirms
    /// already admits the fix target must be `RequiresLockfileUpdate`, never rewritten.
    #[test]
    fn test_classify_requirement_already_admits_fix_is_requires_lockfile_update() {
        let dep = dep("serde", "1");
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: true,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(item.outcome, Outcome::RequiresLockfileUpdate { .. });
        assert_eq!(
            item.target(),
            Some(&deps_core::ConcreteVersion::from("1.0.2"))
        );
    }

    /// Fallback path (GitHub Actions/GitLab CI — no `compile_bounded_requirement`): the declared
    /// literal already spelling the fix text verbatim still resolves to
    /// `RequiresLockfileUpdate` via `plan_vulnerability_fix`'s own no-op guard.
    #[test]
    fn test_classify_no_compile_requirement_falls_back_to_no_op_guard() {
        let dep = dep("serde", "1.0.2");
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            NO_COMPILE_REQUIREMENT_FORMATTER.for_dependency::<MockDep>(),
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(item.outcome, Outcome::RequiresLockfileUpdate { .. });
    }

    /// #1566 S1 regression: a requirement shape (e.g. Cargo's compound `">=1.2, <1.5"`) whose
    /// formatter echoes `current` back unchanged, while a real comparator has already
    /// confirmed the fix is NOT admitted, must be `Unfixable(UnsupportedRequirementShape)` —
    /// never `RequiresLockfileUpdate`, whose message would falsely tell the operator the
    /// vulnerability is already resolved by regenerating the lock file.
    #[test]
    fn test_classify_unsupported_requirement_shape_is_unfixable_not_requires_lockfile_update() {
        let dep = dep("foo", ">=1.2, <1.5");
        let dv = verified_dv("1.5.2");
        let analysis = test_analysis(cached_with("foo", "1.5.2"), HashSet::new());
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("foo"),
            &analysis,
            UnsupportedShapeFormatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::UnsupportedRequirementShape { .. }),
            "expected Unfixable(UnsupportedRequirementShape), got {:?}",
            item.outcome
        );
        assert_eq!(
            item.target(),
            Some(&deps_core::ConcreteVersion::from("1.5.2")),
            "an Unfixable item with a rejected fix target must report it (#1614)"
        );
        assert_eq!(
            item.advisory_ids,
            [deps_core::test_util::osv_id("RUSTSEC-2024-0001")],
            "#1618"
        );
        assert!(
            !item.reason().contains("regenerate the lock file"),
            "message must not claim the fix is already admitted: {}",
            item.reason()
        );
    }

    /// #2101: a requirement whose raw matcher admits the fix (`Some(true)`) but whose
    /// `bounded_requirement_already_resolves_to` override reports `false` (NuGet bounded ranges
    /// resolve to their lower bound, below the fix) is `Unfixable`, not `RequiresLockfileUpdate`:
    /// no lock-only update can reach the fix.
    #[test]
    fn test_classify_requirement_admitted_but_resolving_below_the_fix_is_unfixable() {
        let dep = dep("foo", "1.5.2");
        let dv = verified_dv("1.5.2");
        let analysis = test_analysis(cached_with("foo", "1.5.2"), HashSet::new());
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("foo"),
            &analysis,
            BoundedRangeLikeFormatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::UnsupportedRequirementShape { .. }),
            "expected Unfixable(UnsupportedRequirementShape), got {:?}",
            item.outcome
        );
    }

    /// Code review regression (S1 fix): a matcher that cannot decide (`None`, like
    /// `Pep440Matcher::matches` on an unparseable comparison) must not be treated as a
    /// confirmed exclusion — falls back to `RequiresLockfileUpdate`, the legacy "assume already
    /// fixed" reading, rather than a false `Unfixable(UnsupportedRequirementShape)`.
    #[test]
    fn test_classify_indeterminate_matcher_is_requires_lockfile_update_not_unfixable() {
        let dep = dep("foo", "1.5.2");
        let dv = verified_dv("1.5.2");
        let analysis = test_analysis(cached_with("foo", "1.5.2"), HashSet::new());
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("foo"),
            &analysis,
            IndeterminateFormatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::RequiresLockfileUpdate { .. },
            "expected RequiresLockfileUpdate, got {:?}",
            item.outcome
        );
    }

    /// US-003 mixed-outcome regression: spec.md's own US-003 fixture has one dependency whose
    /// requirement does not yet admit the fix (`Applied`) alongside one whose requirement
    /// already does (`RequiresLockfileUpdate`) — this proves both outcomes are reachable from
    /// the same classification function with the S1 gate wired in, not that a real
    /// `plan_security_updates` run over both dependencies at once shares no state (each call
    /// below is independent, driven by its own `TestFormatter` verdict; N2, critic re-review:
    /// this test cannot and does not rule out a shared-state bug across dependencies within
    /// one `plan_security_updates` call — that would need a network-mocked end-to-end test,
    /// out of scope here).
    #[test]
    fn test_classify_us003_mixed_outcomes_are_both_reachable() {
        let rewrite_dep = dep("serde", "0.9");
        let rewrite_dv = verified_dv("1.0.2");
        let rewrite_analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let rewrite_formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let rewrite_item = classify(
            mock_parse(rewrite_dep),
            &rewrite_dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &rewrite_analysis,
            rewrite_formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );

        let lockfile_dep = dep("tokio", "1");
        let lockfile_dv = verified_dv("1.0.2");
        let lockfile_analysis = test_analysis(cached_with("tokio", "1.0.2"), HashSet::new());
        let lockfile_formatter = TestFormatter {
            requirement_already_admits_fix: true,
            osv_native_differs: false,
        };
        let lockfile_item = classify(
            mock_parse(lockfile_dep),
            &lockfile_dv,
            None,
            &deps_core::test_util::package_key("tokio"),
            &lockfile_analysis,
            lockfile_formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );

        assert_matches!(
            rewrite_item.outcome,
            Outcome::Applied { .. },
            "serde's requirement (\"0.9\") does not yet admit 1.0.2, so it must be rewritten"
        );
        assert_eq!(
            rewrite_item.target(),
            Some(&deps_core::ConcreteVersion::from("1.0.2"))
        );
        assert_matches!(
            lockfile_item.outcome,
            Outcome::RequiresLockfileUpdate { .. },
            "tokio's requirement (\"1\") already admits 1.0.2 per spec.md's US-003 fixture, so \
             it must be reported, not rewritten"
        );
        assert_eq!(
            lockfile_item.target(),
            Some(&deps_core::ConcreteVersion::from("1.0.2"))
        );
    }

    /// FR-011: registry fetch failure is `Unfixable`, not silently passed through.
    #[test]
    fn test_classify_fetch_failed_is_unfixable() {
        let dep = dep("serde", "0.9");
        let dv = verified_dv("1.0.2");
        let mut fetch_failed = HashSet::new();
        fetch_failed.insert(NormalizedName::for_test("serde"));
        let analysis = test_analysis(cached_with("serde", "1.0.2"), fetch_failed);
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::FetchFailedOrAbsent)
        );
    }

    /// FR-011: no `PackageVersions` entry at all is `Unfixable`, even without a `fetch_failed`
    /// entry (the two-signal rule).
    #[test]
    fn test_classify_absent_package_versions_is_unfixable() {
        let dep = dep("serde", "0.9");
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(HashMap::new(), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::FetchFailedOrAbsent)
        );
    }

    #[test]
    fn test_classify_no_recommended_fix_is_unfixable() {
        let dep = dep("serde", "0.9");
        // No advisory has a claimable fix (no `fixed_versions`), so `recommended_fix()` is
        // `None`.
        let advisory = std::sync::Arc::new(
            Advisory::new(
                "RUSTSEC-2024-0001".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id"),
        );
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(vec![advisory], 1));
        let analysis = test_analysis(cached_with("serde", "1.2.0"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix)
        );
    }

    #[test]
    fn test_classify_unverified_fix_target_is_unfixable() {
        let dep = dep("serde", "0.9");
        // `fix_target_status` left at `NotChecked` — `fix_target_is_verified` rejects it.
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("RUSTSEC-2024-0001", "1.0.2")],
            1,
        ));
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix)
        );
    }

    /// #1782: a `NoVerifiedFix` row carries no sibling note unless its verdict holds through
    /// sibling tags alone.
    #[test]
    fn test_classify_no_verified_fix_row_without_sibling_matches_has_no_note() {
        let dep = dep("serde", "0.9");
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("RUSTSEC-2024-0001", "1.0.2")],
            1,
        ));
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            TestFormatter {
                requirement_already_admits_fix: false,
                osv_native_differs: false,
            },
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix)
        );
        assert!(item.osv_sibling_match.is_none());
        assert!(sibling_match_note(&dv, &deps_core::test_util::StubFormatter::DEFAULT).is_none());
    }

    /// #1782: a `NoVerifiedFix` row whose verdict holds through sibling tags alone names them.
    #[test]
    fn test_classify_no_verified_fix_row_names_matched_sibling_tags() {
        use deps_core::osv::{MatchedTags, OsvId, OsvVersion};

        let dep = dep("serde", "0.9");
        let id = OsvId::parse("RUSTSEC-2024-0001").expect("valid osv id");
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("RUSTSEC-2024-0001", "1.0.2")],
            1,
        ))
        .with_sibling_matches_for_test(
            OsvVersion::new("0.9.0"),
            [(
                id,
                MatchedTags::new(deps_core::ConcreteVersion::new("v4.9.0"), vec![]),
            )],
        );
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix)
        );
        let note = item.osv_sibling_match.expect("sibling note attached");
        assert!(note.to_string().contains("v4.9.0"), "got: {note}");
    }

    /// #1350 S1 regression: an unverified fix target must report `Unfixable(NoVerifiedFix)`
    /// even when the dependency also has no declared `version_requirement()` — the
    /// `resolve_verified_fix` check must run BEFORE the C1 no-requirement guard, exactly as
    /// the pre-#1350 code's `fix_target_is_verified` check did, or this misreports
    /// `RequiresLockfileUpdate` for a fix that was never actually confirmed safe.
    #[test]
    fn test_classify_unverified_target_with_no_version_requirement_is_unfixable_not_lockfile() {
        let dep = MockDep {
            restriction: None,
            name: PackageName::new("serde"),
            version_req: None,
            version_range: None,
        };
        // `fix_target_status` left at `NotChecked` — never verified.
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("RUSTSEC-2024-0001", "1.0.2")],
            1,
        ));
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix),
            "got {:?}",
            item.outcome
        );
    }

    /// #1350 S1 regression: an unverified fix target must report `Unfixable(NoVerifiedFix)`
    /// even when its (never-verified) target version also happens to appear in the registry's
    /// yanked list — the verification check must run BEFORE the FR-012 yanked filter, exactly
    /// as the pre-#1350 code's combined check did.
    #[test]
    fn test_classify_unverified_target_and_yanked_is_unfixable_no_verified_fix_not_yanked() {
        let dep = dep("serde", "0.9");
        // `fix_target_status` left at `NotChecked` — never verified.
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("RUSTSEC-2024-0001", "1.0.2")],
            1,
        ));
        let mut cached = HashMap::new();
        cached.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::new("1.0.2".into(), std::sync::Arc::from([])).with_yanked(
                std::sync::Arc::from([("1.0.2".into(), RemovalStatus::from_yanked(true))]),
            ),
        );
        let analysis = test_analysis(cached, HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix),
            "got {:?}",
            item.outcome
        );
    }

    /// FR-012: the fix target is present in the registry's yanked list — `Unfixable`, not
    /// written.
    #[test]
    fn test_classify_yanked_fix_target_is_unfixable() {
        let dep = dep("serde", "0.9");
        let dv = verified_dv("1.0.2");
        let mut cached = HashMap::new();
        cached.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::new("1.0.2".into(), std::sync::Arc::from([])).with_yanked(
                std::sync::Arc::from([("1.0.2".into(), RemovalStatus::from_yanked(true))]),
            ),
        );
        let analysis = test_analysis(cached, HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::Yanked { .. })
        );
        assert_eq!(
            item.target(),
            Some(&deps_core::ConcreteVersion::from("1.0.2")),
            "a yanked-unfixable item must report the rejected fix target (#1614)"
        );
        assert_eq!(
            item.advisory_ids,
            [deps_core::test_util::osv_id("RUSTSEC-2024-0001")],
            "#1618"
        );
    }

    /// #1344 C3: since the requirement-already-admits-fix gate moved inside
    /// `plan_vulnerability_fix`, it now runs AFTER the FR-012 yanked filter, not before it —
    /// a requirement that already admits the fix AND a yanked fix target must report
    /// `Unfixable(Yanked)`, not `RequiresLockfileUpdate`: a yanked version is never actually
    /// selected by re-resolving regardless of what the declared requirement admits, so
    /// `Unfixable(Yanked)` is the more truthful classification. Pins this intentional
    /// ordering so a future refactor that reverts it is a visible test failure, not a silent
    /// behavior change.
    #[test]
    fn test_classify_requirement_admits_fix_and_yanked_is_unfixable_yanked_not_lockfile() {
        let dep = dep("serde", "1");
        let dv = verified_dv("1.0.2");
        let mut cached = HashMap::new();
        cached.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::new("1.0.2".into(), std::sync::Arc::from([])).with_yanked(
                std::sync::Arc::from([("1.0.2".into(), RemovalStatus::from_yanked(true))]),
            ),
        );
        let analysis = test_analysis(cached, HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: true,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::Yanked { .. })
        );
    }

    /// SC-005: the yank filter must compare via the ecosystem's *native* version spelling,
    /// not OSV's raw wire form — proven here with a formatter whose two forms diverge
    /// (mirrors PyPI/Maven/NuGet).
    #[test]
    fn test_classify_yank_filter_uses_native_form_not_osv_wire_form() {
        let dep = dep("serde", "0.9");
        // `fixed_versions` is OSV's own wire-form spelling ("1.0.2"); `fix_target_status` is
        // already converted to native form ("v1.0.2") — matching what `osv_version_to_native`
        // would have produced and what `fix_target_is_verified` compares against.
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("RUSTSEC-2024-0001", "1.0.2")],
            1,
        ))
        .with_fix_target_status(UpgradeStatus::CandidateClean {
            version: ConcreteVersion::new("v1.0.2"),
        });
        let mut cached = HashMap::new();
        cached.insert(
            NormalizedName::for_test("serde"),
            PackageVersions::new("v1.0.2".into(), std::sync::Arc::from([])).with_yanked(
                std::sync::Arc::from([("v1.0.2".into(), RemovalStatus::from_yanked(true))]),
            ),
        );
        let analysis = test_analysis(cached, HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: true,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::Yanked { .. }),
            "the yanked native-form entry (v1.0.2) must match the converted native-form fix \
             target, not the raw OSV wire form (1.0.2), which was never in the yanked list"
        );
    }

    /// FR-013: an ecosystem that never reports yank status (`yanked` structurally empty) must
    /// not be converted to `Unfixable` solely for that reason — the filter is inert, not a
    /// failure.
    #[test]
    fn test_classify_empty_yanked_list_is_fail_open() {
        let dep = dep("serde", "0.9");
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(item.outcome, Outcome::Applied { .. });
    }

    /// FR-008: a matching `[update].ignore` rule is reported as overridden, never suppressed.
    #[test]
    fn test_classify_ignore_rule_is_overridden_not_suppressed() {
        let dep = dep("serde", "0.9");
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let ignore_rules = IgnoreRules::new(
            vec![IgnoreRule {
                name: "serde".to_string(),
                update_types: None,
            }],
            &formatter,
        );
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &ignore_rules,
        );
        assert_matches!(item.outcome, Outcome::Applied { .. });
        assert!(
            item.ignore_rule_overridden,
            "a matching rule must be reported as overridden, not silently applied"
        );
    }

    /// M8: `current` must be the resolved in-use version, not the bare declared requirement
    /// text — a security report must show which version is actually vulnerable.
    #[test]
    fn test_classify_current_falls_back_to_declared_requirement_when_unresolvable() {
        let dep = dep("serde", "0.9");
        let dv = verified_dv("1.0.2");
        let analysis = test_analysis(cached_with("serde", "1.0.2"), HashSet::new());
        let formatter = TestFormatter {
            requirement_already_admits_fix: false,
            osv_native_differs: false,
        };
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("serde"),
            &analysis,
            formatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        // No lockfile-resolved version in `analysis.resolved_versions` and Cargo's bare "0.9"
        // is a caret range (not a pin), so `resolve_in_use_version` returns `None` and this
        // falls back to the declared requirement text.
        assert_eq!(
            item.current,
            CurrentVersion::Declared(VersionReq::new("0.9"))
        );
    }

    /// Issue #1578 gap 1: the mock-only `NoOpRewrite`/`UnsupportedRequirementShape` regression
    /// (`test_classify_unsupported_requirement_shape_is_unfixable_not_requires_lockfile_update`)
    /// proves the *decision logic*, but not that Cargo's real `semver`-backed matcher actually
    /// returns `Some(false)` (not `None`/`Some(true)`) for this exact compound-requirement/fix
    /// pair. This exercises the real `deps_engine::setup::CargoFormatter` (Cargo's own
    /// `deps_cargo::CargoFormatter`, reached through deps-engine's ecosystem registry rather
    /// than linking deps-cargo directly) end to end: its own
    /// `format_version_replacing` echoes a compound requirement back unchanged (reaching
    /// `NoOpRewrite`), and its `compile_bounded_requirement` (real `semver::VersionReq`) must confirm
    /// `1.5.2` is excluded by `">=1.2, <1.5"`.
    #[test]
    fn test_classify_real_cargo_formatter_compound_requirement_confirms_exclusion() {
        let dv = verified_dv("1.5.2");
        let analysis = test_analysis(cached_with("foo", "1.5.2"), HashSet::new());
        let item = classify(
            real_cargo_parse("foo", ">=1.2, <1.5"),
            &dv,
            None,
            &deps_core::test_util::package_key("foo"),
            &analysis,
            deps_engine::setup::CargoFormatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::UnsupportedRequirementShape { .. }),
            "real Cargo semver matcher must confirm 1.5.2 is excluded by \">=1.2, <1.5\", got {:?}",
            item.outcome
        );
    }

    /// #1779: a SHA pin whose fix version has no release tag in a complete tag list is
    /// `Unfixable(NoReleaseTagForFix)` — never `RequiresLockfileUpdate`, which would claim the
    /// declared requirement already admits the fix.
    #[test]
    fn test_classify_commit_pin_without_release_tag_is_unfixable_not_requires_lockfile_update() {
        let dep = dep("foo", "0.9");
        let dv = verified_dv("1.5.2");
        let analysis = test_analysis(cached_with("foo", "1.5.2"), HashSet::new());
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("foo"),
            &analysis,
            CommitPinFormatter(deps_core::lsp_helpers::CommitRewrite::NoReleaseTag),
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
                &item.outcome,
                Outcome::Unfixable(UnfixableReason::NoReleaseTagForFix { target })
                    if target.as_str() == "1.5.2"
            ,
            "got {:?}",
            item.outcome
        );
        assert!(!item.advisory_ids.is_empty());
    }

    /// #1779: a missing, cold or truncated tag list cannot prove the tag absent, so the commit
    /// pin is `NoVerifiedFix`, never `NoReleaseTagForFix` or `RequiresLockfileUpdate`.
    #[test]
    fn test_classify_commit_pin_with_unavailable_index_is_no_verified_fix() {
        let dep = dep("foo", "0.9");
        let dv = verified_dv("1.5.2");
        let analysis = test_analysis(cached_with("foo", "1.5.2"), HashSet::new());
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("foo"),
            &analysis,
            CommitPinFormatter(deps_core::lsp_helpers::CommitRewrite::IndexUnavailable),
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::NoVerifiedFix),
            "got {:?}",
            item.outcome
        );
    }

    const GHA_SHA_PIN: &str = "1111111111111111111111111111111111111111";

    /// Runs `--security-only`'s real fix-target pipeline for one GitHub Actions SHA pin whose
    /// OSV fix version is `fix`, over a real `GithubActionsFormatter` backed by `index`
    /// (`None`: the repository's tags were never fetched): `build_scan_targets`,
    /// `collect_fix_target_resolutions` (which can resolve nothing here without a live OSV
    /// check), then `classify_vulnerable_dependency`.
    fn classify_gha_sha_pin(
        index: Option<deps_core::lsp_helpers::TagIndex>,
        fix: &str,
    ) -> PlannedUpdateItem {
        use deps_engine::setup::{GithubActionsFormatter, parse_workflow_yaml};

        let yaml = format!(
            "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: owner/action@{GHA_SHA_PIN} # v1.0.0\n"
        );
        let uri = deps_core::test_util::test_uri("/test/.github/workflows/ci.yml");
        let parse_result = parse_workflow_yaml(&yaml, &uri).expect("valid workflow");
        let tag_index = std::sync::Arc::new(deps_engine::setup::RepositoryIndexes::default());
        if let Some(index) = index {
            tag_index.insert(PackageName::new("owner/action"), std::sync::Arc::new(index));
        }
        let formatter = GithubActionsFormatter::new(std::sync::Arc::clone(&tag_index));
        let document = stub_document_with(
            parse_result,
            GithubActionsFormatter::new(tag_index),
            EcosystemId::GithubActions,
        );

        let vuln_keys = document.vulnerability_keys(&HashMap::new(), None);
        let mut key = None;
        document.for_each_formatted_dependency(&mut |bound| {
            key = Some(deps_core::osv::vuln_key_for(
                bound.dependency(),
                Some(&vuln_keys),
                bound.formatter(),
            ));
        });
        let key = key.expect("one dependency");
        let dv = deps_core::osv::DependencyVulnerabilities::new(Capped::new(
            vec![advisory("GHSA-aaaa-bbbb-cccc", fix)],
            1,
        ));
        let mut vulnerabilities = deps_core::osv::VulnerabilityMap::new();
        vulnerabilities.insert(key.clone(), ScanOutcome::Vulnerable(dv.clone()));

        let (targets, _skipped) = deps_engine::classify::osv::build_scan_targets(
            document.as_ref(),
            &HashMap::new(),
            &HashMap::new(),
        );
        let osv_name_by_key = deps_engine::classify::osv::osv_name_by_key(&targets);
        let candidate_tags =
            deps_engine::classify::osv::candidate_tag_sources(document.as_ref(), &vuln_keys);
        let (resolved, _live) = deps_engine::classify::osv::collect_fix_target_resolutions(
            &vulnerabilities,
            &[key],
            &osv_name_by_key,
            &deps_core::osv::LatestStatusMap::new(),
            &candidate_tags,
            &formatter,
            &deps_engine::classify::osv::FixTargetRegistry::default(),
        );
        assert!(
            resolved.is_empty(),
            "a fix version without a release tag is rejected by the fix-target gate: {resolved:?}"
        );

        let analysis = test_analysis(cached_with("owner/action", "v1.2.0"), HashSet::new());
        classify_bound(
            document.as_ref(),
            &dv,
            &analysis,
            "owner/action",
            EcosystemId::GithubActions,
        )
    }

    fn gha_index(
        coverage: deps_core::pagination::ListCoverage,
    ) -> deps_core::lsp_helpers::TagIndex {
        let sha = deps_core::lsp_helpers::CommitSha::parse(GHA_SHA_PIN).unwrap();
        deps_core::lsp_helpers::TagIndex::from_tags([("v1.0.0", &sha)]).with_coverage(coverage)
    }

    /// #1779 end to end: the fix-target gate rejects a SHA pin's tagless fix version, yet the row
    /// still says why — no release tag in a complete tag list — instead of a generic
    /// no-verified-fix.
    #[test]
    fn test_gha_sha_pin_fix_without_release_tag_reports_no_release_tag() {
        let item = classify_gha_sha_pin(
            Some(gha_index(deps_core::pagination::ListCoverage::Complete)),
            "v1.2.0",
        );
        assert_matches!(
                &item.outcome,
                Outcome::Unfixable(UnfixableReason::NoReleaseTagForFix { target })
                    if target.as_str() == "v1.2.0"
            ,
            "got {:?}",
            item.outcome
        );
        assert!(!item.advisory_ids.is_empty());
    }

    /// #1779 end to end: a truncated or never-fetched tag list cannot prove the tag absent.
    #[test]
    fn test_gha_sha_pin_fix_with_unavailable_tag_list_is_no_verified_fix() {
        for index in [
            Some(gha_index(deps_core::pagination::ListCoverage::Truncated)),
            None,
        ] {
            let item = classify_gha_sha_pin(index, "v1.2.0");
            assert_matches!(
                item.outcome,
                Outcome::Unfixable(UnfixableReason::NoVerifiedFix),
                "got {:?}",
                item.outcome
            );
        }
    }

    /// #1779 (G4): a fix version that does have a release tag still plans and applies, rewriting
    /// the pin to that tag's commit.
    #[test]
    fn test_gha_sha_pin_fix_with_release_tag_is_applied() {
        use deps_engine::setup::{GithubActionsFormatter, parse_workflow_yaml};

        let yaml = format!(
            "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: owner/action@{GHA_SHA_PIN} # v1.0.0\n"
        );
        let uri = deps_core::test_util::test_uri("/test/.github/workflows/ci.yml");
        let parse_result = parse_workflow_yaml(&yaml, &uri).expect("valid workflow");
        let new_sha = deps_core::lsp_helpers::CommitSha::parse(&"2".repeat(40)).unwrap();
        let old_sha = deps_core::lsp_helpers::CommitSha::parse(GHA_SHA_PIN).unwrap();
        let index = deps_core::lsp_helpers::TagIndex::from_tags([
            ("v1.0.0", &old_sha),
            ("v1.2.0", &new_sha),
        ]);
        let tag_index = std::sync::Arc::new(deps_engine::setup::RepositoryIndexes::default());
        tag_index.insert(PackageName::new("owner/action"), std::sync::Arc::new(index));
        let document = stub_document_with(
            parse_result,
            GithubActionsFormatter::new(tag_index),
            EcosystemId::GithubActions,
        );
        let dv = verified_dv("v1.2.0");
        let analysis = test_analysis(cached_with("owner/action", "v1.2.0"), HashSet::new());
        let item = classify_bound(
            document.as_ref(),
            &dv,
            &analysis,
            "owner/action",
            EcosystemId::GithubActions,
        );
        assert_matches!(
                &item.outcome,
                Outcome::Applied { edit, .. } if edit.new_text.contains(&"2".repeat(40))
            ,
            "got {:?}",
            item.outcome
        );
    }

    /// #2582: the value behind an unresolved property is unknown and usually a fixed version, so it
    /// is a manual edit; a missing version or a non-property reference stays a lock-file update.
    #[cfg(feature = "nuget")]
    #[test]
    fn test_classify_nuget_unresolved_property_is_skipped_as_not_literal() {
        use deps_engine::setup::{NuGetFormatter, parse_project_file};

        let outcome_of = |version: &str| {
            let project = format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"Newtonsoft.Json\"{version} /></ItemGroup></Project>"
            );
            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let document = stub_document_with(
                parse_project_file(&project, &uri).expect("valid project"),
                NuGetFormatter,
                EcosystemId::NuGet,
            );
            classify_bound(
                document.as_ref(),
                &verified_dv("13.0.1"),
                &test_analysis(cached_with("Newtonsoft.Json", "13.0.1"), HashSet::new()),
                "Newtonsoft.Json",
                EcosystemId::NuGet,
            )
            .outcome
        };

        assert_matches!(
            outcome_of(" Version=\"$(V)\""),
            Outcome::Skipped {
                reason: crate::update::SkipReason::NotSafelyEditable(
                    crate::update::NotEditable::Unplannable(UnplannableReason::NonLiteralSpan)
                ),
                ..
            }
        );
        for version in ["", " Version=\"%(V)\"", " Version=\"@(V)\""] {
            let outcome = outcome_of(version);
            assert_matches!(outcome, Outcome::RequiresLockfileUpdate { .. }, "{version}");
        }
    }

    /// #2566, #2582: a variable holding a float or a range that reaches the fix needs only a
    /// lock-file update, while a fixed version below the fix is a manual edit.
    #[cfg(feature = "gradle")]
    #[test]
    fn test_classify_gradle_variable_is_skipped_only_when_it_cannot_reach_the_fix() {
        use deps_engine::setup::{GradleFormatter, parse_gradle};

        let outcome_of = |value: &str| {
            let dir = tempfile::tempdir().expect("temp dir");
            std::fs::write(dir.path().join("gradle.properties"), format!("v={value}\n"))
                .expect("write properties");
            let script = "dependencies {\n    implementation \"com.acme:lib:$v\"\n}\n";
            let uri = url::Url::from_file_path(dir.path().join("build.gradle")).expect("file URI");
            let document = stub_document_with(
                parse_gradle(script, &uri).expect("valid script"),
                GradleFormatter,
                EcosystemId::Gradle,
            );
            classify_bound(
                document.as_ref(),
                &verified_dv("1.5.0"),
                &test_analysis(cached_with("com.acme:lib", "1.5.0"), HashSet::new()),
                "com.acme:lib",
                EcosystemId::Gradle,
            )
            .outcome
        };

        for value in ["1.+", "[1.0,2.0)"] {
            let outcome = outcome_of(value);
            assert_matches!(outcome, Outcome::RequiresLockfileUpdate { .. }, "{value}");
        }
        assert_matches!(
            outcome_of("1.2.0"),
            Outcome::Skipped {
                reason: crate::update::SkipReason::NotSafelyEditable(
                    crate::update::NotEditable::Unplannable(UnplannableReason::NonLiteralSpan)
                ),
                ..
            }
        );
    }

    /// Issue #1578 gap 2: an oversized requirement must be rejected as `Unfixable` before ever
    /// reaching `compile_bounded_requirement` — `PanicsIfCompiledFormatter` panics if that call is
    /// made, so this fails loudly (not just with the wrong outcome) if the gate is removed or
    /// reordered after the `compile_bounded_requirement` call.
    #[test]
    fn test_classify_oversized_requirement_never_reaches_compile_requirement() {
        let oversized_req = "1".repeat(MAX_REQUIREMENT_LEN + 1);
        let dep = dep("foo", &oversized_req);
        let dv = verified_dv("1.5.2");
        let analysis = test_analysis(cached_with("foo", "1.5.2"), HashSet::new());
        let item = classify(
            mock_parse(dep),
            &dv,
            None,
            &deps_core::test_util::package_key("foo"),
            &analysis,
            PanicsIfCompiledFormatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        // #1578 S1: `OversizedRequirement`, not `UnsupportedRequirementShape` — the matcher
        // (which would have panicked) never ran, so this is a size-based fail-closed guard, not
        // a confirmed exclusion.
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::OversizedRequirement { .. }),
            "got {:?}",
            item.outcome
        );
        assert_eq!(
            item.advisory_ids,
            [deps_core::test_util::osv_id("RUSTSEC-2024-0001")],
            "#1618"
        );
        assert_eq!(
            item.target(),
            Some(&deps_core::ConcreteVersion::from("1.5.2")),
            "an oversized-requirement-unfixable item must report the rejected fix target (#1614)"
        );
    }

    /// #1578 M2: exactly at `MAX_REQUIREMENT_LEN` must NOT be treated as oversized
    /// (`requirement_is_oversized` uses strict `>`) — falls through to the real matcher, which
    /// confirms the compound requirement excludes the fix (`UnsupportedRequirementShape`, not
    /// `OversizedRequirement`).
    #[test]
    fn test_classify_requirement_at_exact_cap_is_not_oversized() {
        let head = ">=1.2,";
        let tail = " <1.5";
        let padding = " ".repeat(MAX_REQUIREMENT_LEN - head.len() - tail.len());
        let requirement = format!("{head}{padding}{tail}");
        assert_eq!(requirement.len(), MAX_REQUIREMENT_LEN);

        let dv = verified_dv("1.5.2");
        let analysis = test_analysis(cached_with("foo", "1.5.2"), HashSet::new());
        let item = classify(
            real_cargo_parse("foo", &requirement),
            &dv,
            None,
            &deps_core::test_util::package_key("foo"),
            &analysis,
            deps_engine::setup::CargoFormatter,
            EcosystemId::Cargo,
            &IgnoreRules::empty(),
        );
        assert_matches!(
            item.outcome,
            Outcome::Unfixable(UnfixableReason::UnsupportedRequirementShape { .. }),
            "expected the matcher to run at the exact cap and confirm exclusion, got {:?}",
            item.outcome
        );
    }

    #[test]
    fn test_affected_ranges_captures_every_advisory_only_for_a_complete_list() {
        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test".to_string(),
                "2023-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid id"),
        );
        let package = deps_core::osv::OsvPackageName::new("lodash").expect("name");
        let eco = deps_core::osv::OsvEcosystem::Npm;
        let dv_of = |total| {
            deps_core::osv::DependencyVulnerabilities::new(Capped::new(
                vec![std::sync::Arc::clone(&advisory)],
                total,
            ))
        };

        assert_eq!(
            affected_ranges(&dv_of(1), &package, eco).map(|r| r.len()),
            Some(1)
        );
        assert_eq!(affected_ranges(&dv_of(2), &package, eco), None);
    }

    /// Only an `Applied` item writes a version, so only it says how old that version is.
    #[test]
    fn test_only_an_applied_item_gets_a_release_age_note() {
        let dep = MockDep {
            name: PackageName::new("lodash"),
            version_req: None,
            version_range: None,
            restriction: None,
        };
        let key = PackageKey::new(&dep.name, &NO_COMPILE_REQUIREMENT_FORMATTER);
        let mut analysis = test_analysis(HashMap::new(), HashSet::new());
        analysis.cached_versions.insert(
            key.normalized().clone(),
            PackageVersions::latest_only("1.0.1")
                .with_missing_publish_time(deps_core::MissingPublishTime::LookupCut),
        );
        let note_for = |outcome: Outcome| {
            let item = PlannedUpdateItem::new(
                "lodash".to_string(),
                CurrentVersion::Unknown,
                outcome,
                Vec::new(),
                crate::update::IgnoreRuleOverride::NotOverridden,
                None,
                None,
            );
            annotate_release_age(
                item,
                &dep,
                &key,
                &analysis,
                deps_core::FreshnessSettings::default(),
            )
            .release_age_note
        };
        let target = || ConcreteVersion::new("1.0.1");

        assert_eq!(
            note_for(crate::update::group_tests::applied("1.0.1")),
            Some(crate::update::ReleaseAgeNote::PublishTimeUnknown)
        );
        for outcome in [
            Outcome::Skipped {
                reason: crate::update::SkipReason::VersionSelector,
                target: Some(target()),
            },
            Outcome::Unfixable(UnfixableReason::Yanked { target: target() }),
            Outcome::RequiresLockfileUpdate {
                target: target(),
                ecosystem: EcosystemId::Cargo,
            },
        ] {
            assert_eq!(note_for(outcome.clone()), None, "{outcome:?}");
        }
    }

    fn analysis_with_publish_times() -> (ManifestAnalysis, PackageKey) {
        let name = PackageName::new("lodash");
        let key = PackageKey::new(&name, &NO_COMPILE_REQUIREMENT_FORMATTER);
        let mut analysis = test_analysis(HashMap::new(), HashSet::new());
        let secs = |age: i64| {
            Some(deps_core::PublishTime::from_unix_secs(
                analysis.now.as_unix_secs() - age,
            ))
        };
        let versions = PackageVersions::new(
            ConcreteVersion::new("1.0.2"),
            std::sync::Arc::from(vec![
                ConcreteVersion::new("1.0.2"),
                ConcreteVersion::new("1.0.1"),
                ConcreteVersion::new("1.0.0"),
            ]),
        )
        .with_publish_times(std::sync::Arc::from(vec![
            secs(100),
            secs(10 * 86_400),
            None,
        ]));
        analysis
            .cached_versions
            .insert(key.normalized().clone(), versions);
        (analysis, key)
    }

    #[test]
    fn test_cooldown_held_versions_lists_only_versions_published_inside_the_window() {
        let (analysis, key) = analysis_with_publish_times();

        assert_eq!(
            cooldown_held_versions(&analysis, &key, deps_core::FreshnessSettings::default()),
            vec![crate::update::HeldRelease {
                version: ConcreteVersion::new("1.0.2"),
                cause: crate::update::HoldCause::InsideWindow,
            }]
        );
    }

    #[test]
    fn test_cooldown_held_versions_is_empty_when_freshness_is_disabled() {
        let (analysis, key) = analysis_with_publish_times();

        assert!(
            cooldown_held_versions(&analysis, &key, deps_core::FreshnessSettings::Disabled)
                .is_empty()
        );
    }

    fn held_with_one_version_aged(
        age_secs: i64,
        freshness: deps_core::FreshnessSettings,
    ) -> Vec<crate::update::HeldRelease> {
        let key = PackageKey::new(
            &PackageName::new("lodash"),
            &NO_COMPILE_REQUIREMENT_FORMATTER,
        );
        let mut analysis = test_analysis(HashMap::new(), HashSet::new());
        let published =
            deps_core::PublishTime::from_unix_secs(analysis.now.as_unix_secs() - age_secs);
        let version = ConcreteVersion::new("1.0.0");
        analysis.cached_versions.insert(
            key.normalized().clone(),
            PackageVersions::new(version.clone(), std::sync::Arc::from(vec![version]))
                .with_publish_times(std::sync::Arc::from(vec![Some(published)])),
        );
        cooldown_held_versions(&analysis, &key, freshness)
    }

    /// A cut lookup leaves no per-version times, so `--lockfile regenerate` must withhold any
    /// version, not only `latest`. Without the mark, undated versions stay unheld.
    #[test]
    fn test_cooldown_held_versions_holds_every_version_after_a_cut_lookup() {
        let key = PackageKey::new(
            &PackageName::new("lodash"),
            &NO_COMPILE_REQUIREMENT_FORMATTER,
        );
        let available = vec![ConcreteVersion::new("1.0.1"), ConcreteVersion::new("1.0.0")];
        let undated = PackageVersions::new(
            ConcreteVersion::new("1.0.1"),
            std::sync::Arc::from(available.clone()),
        );
        let held = |versions: PackageVersions| {
            let mut analysis = test_analysis(HashMap::new(), HashSet::new());
            analysis
                .cached_versions
                .insert(key.normalized().clone(), versions);
            cooldown_held_versions(&analysis, &key, deps_core::FreshnessSettings::default())
        };

        let cut = undated
            .clone()
            .with_missing_publish_time(deps_core::MissingPublishTime::LookupCut);
        let (versions, causes): (Vec<_>, Vec<_>) = held(cut)
            .into_iter()
            .map(|release| (release.version, release.cause))
            .unzip();
        assert_eq!(versions, available);
        assert_eq!(causes, [crate::update::HoldCause::PublishTimeUnknown; 2]);
        assert!(held(undated).is_empty());
    }

    /// A partial cut holds exactly the version whose publish time was lost (#2228).
    #[test]
    fn test_cooldown_held_versions_holds_the_lost_version_of_a_partial_cut() {
        let key = PackageKey::new(
            &PackageName::new("lodash"),
            &NO_COMPILE_REQUIREMENT_FORMATTER,
        );
        let mut analysis = test_analysis(HashMap::new(), HashSet::new());
        let old =
            deps_core::PublishTime::from_unix_secs(analysis.now.as_unix_secs() - 100 * 86_400);
        let versions = PackageVersions::new(
            ConcreteVersion::new("1.0.1"),
            std::sync::Arc::from(vec![
                ConcreteVersion::new("1.0.1"),
                ConcreteVersion::new("1.0.0"),
            ]),
        )
        .with_release_ages(std::sync::Arc::from(vec![
            deps_core::ReleaseAge::Dated(old),
            deps_core::ReleaseAge::Missing(deps_core::MissingPublishTime::LookupCut),
        ]));
        analysis
            .cached_versions
            .insert(key.normalized().clone(), versions);

        assert_eq!(
            cooldown_held_versions(&analysis, &key, deps_core::FreshnessSettings::default()),
            vec![crate::update::HeldRelease {
                version: ConcreteVersion::new("1.0.0"),
                cause: crate::update::HoldCause::PublishTimeUnknown,
            }]
        );
    }

    /// A `latest` whose publish time was lost is held by itself; its dated older sibling is not.
    #[test]
    fn test_cooldown_held_versions_holds_a_latest_whose_publish_time_was_lost() {
        let key = PackageKey::new(
            &PackageName::new("lodash"),
            &NO_COMPILE_REQUIREMENT_FORMATTER,
        );
        let mut analysis = test_analysis(HashMap::new(), HashSet::new());
        let old =
            deps_core::PublishTime::from_unix_secs(analysis.now.as_unix_secs() - 100 * 86_400);
        let versions = PackageVersions::new(
            ConcreteVersion::new("1.0.1"),
            std::sync::Arc::from(vec![
                ConcreteVersion::new("1.0.1"),
                ConcreteVersion::new("1.0.0"),
            ]),
        )
        .with_release_ages(std::sync::Arc::from(vec![
            deps_core::ReleaseAge::Missing(deps_core::MissingPublishTime::LookupCut),
            deps_core::ReleaseAge::Dated(old),
        ]));
        analysis
            .cached_versions
            .insert(key.normalized().clone(), versions);

        assert_eq!(
            cooldown_held_versions(&analysis, &key, deps_core::FreshnessSettings::default()),
            vec![crate::update::HeldRelease {
                version: ConcreteVersion::new("1.0.1"),
                cause: crate::update::HoldCause::PublishTimeUnknown,
            }]
        );
    }

    /// Without per-version times an active GOSSIP finding still holds a non-latest version.
    #[test]
    fn test_cooldown_held_versions_applies_gossip_to_a_non_latest_version() {
        use deps_core::deps_dev::{GossipCooldown, GossipRiskLevel};

        let key = PackageKey::new(
            &PackageName::new("lodash"),
            &NO_COMPILE_REQUIREMENT_FORMATTER,
        );
        let mut analysis = test_analysis(HashMap::new(), HashSet::new());
        analysis.cached_versions.insert(
            key.normalized().clone(),
            PackageVersions::new(
                ConcreteVersion::new("1.0.1"),
                std::sync::Arc::from(vec![
                    ConcreteVersion::new("1.0.1"),
                    ConcreteVersion::new("1.0.0"),
                ]),
            ),
        );
        analysis.gossip_findings.insert(
            key.normalized().clone(),
            deps_core::test_util::stub_gossip_findings(
                "1.0.0",
                Some(GossipCooldown::new(
                    deps_core::PublishTime::from_unix_secs(i64::MAX / 2),
                    GossipRiskLevel::High,
                )),
            ),
        );

        assert_eq!(
            cooldown_held_versions(&analysis, &key, deps_core::FreshnessSettings::default()),
            vec![crate::update::HeldRelease {
                version: ConcreteVersion::new("1.0.0"),
                cause: crate::update::HoldCause::InsideWindow,
            }]
        );
    }

    #[test]
    fn test_cooldown_held_versions_window_edge_is_exclusive() {
        let window = deps_core::freshness::DEFAULT_COOLDOWN_SECS.cast_signed();
        let default = deps_core::FreshnessSettings::default();

        assert_eq!(held_with_one_version_aged(window - 1, default).len(), 1);
        assert!(held_with_one_version_aged(window, default).is_empty());
    }

    #[test]
    fn test_cooldown_held_versions_honours_a_custom_window() {
        let custom = deps_core::FreshnessSettings::Enabled {
            cooldown: deps_core::CooldownWindow::from_secs(60),
        };

        assert_eq!(held_with_one_version_aged(59, custom).len(), 1);
        assert!(held_with_one_version_aged(100, custom).is_empty());
    }

    #[test]
    fn test_cooldown_held_versions_without_per_version_times_judges_only_latest() {
        let key = PackageKey::new(
            &PackageName::new("lodash"),
            &NO_COMPILE_REQUIREMENT_FORMATTER,
        );
        let mut analysis = test_analysis(HashMap::new(), HashSet::new());
        let recent = deps_core::PublishTime::from_unix_secs(analysis.now.as_unix_secs() - 10);
        analysis.cached_versions.insert(
            key.normalized().clone(),
            PackageVersions::new(
                ConcreteVersion::new("1.0.1"),
                std::sync::Arc::from(vec![
                    ConcreteVersion::new("1.0.1"),
                    ConcreteVersion::new("1.0.0"),
                ]),
            )
            .with_published_at(recent),
        );

        assert_eq!(
            cooldown_held_versions(&analysis, &key, deps_core::FreshnessSettings::default()),
            vec![crate::update::HeldRelease {
                version: ConcreteVersion::new("1.0.1"),
                cause: crate::update::HoldCause::InsideWindow,
            }]
        );
    }

    #[test]
    fn test_cooldown_held_versions_is_empty_without_registry_data() {
        let (mut analysis, key) = analysis_with_publish_times();
        analysis.cached_versions.clear();

        assert!(
            cooldown_held_versions(&analysis, &key, deps_core::FreshnessSettings::default())
                .is_empty()
        );
    }
}
