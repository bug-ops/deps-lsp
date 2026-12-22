//! Exit-code mapping (FR-011, FR-012): 0 clean, 1 policy violation, 2 execution error.

use crate::report::{CheckReport, FailOnPolicy, OsvCoverage};
use crate::update::UpdateRun;
use crate::update::regen::LockfileOutcome;
#[cfg(any(doc, test))]
use crate::update::{Outcome, SkipReason};
use deps_core::policy_config::OsvChecks;

/// The process exited cleanly: no finding matched the `--fail-on` policy.
pub const EXIT_CLEAN: i32 = 0;
/// At least one finding matched the `--fail-on` policy.
pub const EXIT_POLICY_VIOLATION: i32 = 1;
/// A registry required by a non-offline run was unreachable, or another execution error
/// occurred (a malformed `deps.toml`, an unreadable explicitly-given manifest path, ...).
pub const EXIT_EXECUTION_ERROR: i32 = 2;

/// Whether a `check` run's execution hit a registry/parse failure independent of any
/// `--fail-on` policy violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionOutcome {
    /// No execution-level registry/parse failure occurred.
    Clean,
    /// A registry required by a non-offline run was unreachable, or another execution error
    /// occurred (a malformed `deps.toml`, an unreadable explicitly-given manifest path, ...).
    Failed,
}

impl ExecutionOutcome {
    /// Builds an `ExecutionOutcome` from the accumulated execution-error flag (`true` means
    /// [`Self::Failed`]).
    ///
    /// The single, explicitly named conversion point from that boundary's `bool`
    /// representation (issue #1436 S1) — deliberately not a `From<bool>` impl; see
    /// `deps_core::cache::NetworkMode::from_offline_flag`'s doc for why an ambient blanket
    /// impl defeats the point of typing this API.
    #[must_use]
    pub fn from_had_execution_error(had_execution_error: bool) -> Self {
        if had_execution_error {
            Self::Failed
        } else {
            Self::Clean
        }
    }
}

/// Computes the process exit code for a completed `check` run.
///
/// A real policy violation (T021) always reports as `1`, even when `had_execution_error` is
/// also set: a genuine `--fail-on` hit is the more actionable signal, and an unrelated
/// registry/parse error elsewhere in the run must not hide it behind a less specific `2`
/// (spec 062 review S3 — the original precedence order lost this signal, e.g. one malformed
/// manifest anywhere in a monorepo turning a real `--fail-on vulnerable` hit from `1` into
/// `2`). `had_execution_error` only takes precedence over an otherwise-*clean* policy result:
/// a run that could not reach a registry it needed, or failed to parse a manifest, produced
/// an incomplete report, so its exit code must never claim a clean `0`, even when nothing
/// already-resolved happened to violate `policy`.
///
/// # Examples
///
/// ```
/// use deps_cli::exit::{EXIT_CLEAN, EXIT_EXECUTION_ERROR, EXIT_POLICY_VIOLATION, ExecutionOutcome, exit_code};
/// use deps_cli::report::{CheckReport, FailOnPolicy, FailOnToken, OsvCoverage};
/// use deps_core::NetworkMode;
/// use deps_core::policy_config::OsvChecks;
///
/// let clean = CheckReport::default();
/// let policy = FailOnPolicy::default_categories();
/// let coverage = OsvCoverage::default();
/// let osv = OsvChecks::resolve(true, NetworkMode::Online);
/// assert_eq!(exit_code(&clean, &policy, &coverage, osv, ExecutionOutcome::Clean), EXIT_CLEAN);
/// assert_eq!(exit_code(&clean, &policy, &coverage, osv, ExecutionOutcome::Failed), EXIT_EXECUTION_ERROR);
///
/// let strict = FailOnPolicy::from_tokens(&[FailOnToken::Unchecked]);
/// let unchecked = OsvCoverage::new(1, 0);
/// assert_eq!(
///     exit_code(&clean, &strict, &unchecked, osv, ExecutionOutcome::Clean),
///     EXIT_POLICY_VIOLATION
/// );
///
/// let outage = OsvCoverage::default().with_query_failed(1);
/// assert_eq!(
///     exit_code(&clean, &policy, &outage, osv, ExecutionOutcome::Clean),
///     EXIT_POLICY_VIOLATION
/// );
/// ```
#[must_use]
pub fn exit_code(
    report: &CheckReport,
    policy: &FailOnPolicy,
    coverage: &OsvCoverage,
    osv: OsvChecks,
    had_execution_error: ExecutionOutcome,
) -> i32 {
    if policy.matches(&report.findings)
        || policy.coverage_violated(coverage, osv)
        || policy.scan_failure_violated(coverage)
    {
        return EXIT_POLICY_VIOLATION;
    }
    if had_execution_error == ExecutionOutcome::Failed {
        return EXIT_EXECUTION_ERROR;
    }
    EXIT_CLEAN
}

/// Computes the process exit code for a completed `update` run (spec §5's exit-code table,
/// as amended by S3 — see below).
///
/// `0` if every item is [`Outcome::Applied`] or [`Outcome::AppliedViaLockfile`], the plan was
/// empty (nothing eligible), or every other item is a deliberate exclusion
/// ([`Outcome::Skipped`] with reason [`SkipReason::NotRequested`] — a `--package` narrowing —
/// [`Outcome::Skipped`] with reason [`SkipReason::IgnoreRule`] — a `[update].ignore` match —
/// [`Outcome::Skipped`] with reason [`SkipReason::WithinFreshnessCooldown`], issue #1525's
/// automatic, policy-driven pause rather than a failed fix attempt — **not guaranteed to
/// self-resolve**: it clears only once a release survives long enough to age past the cooldown
/// window without a newer release replacing it, so a package publishing at least once per
/// window can stay skipped indefinitely (see [`SkipReason::WithinFreshnessCooldown`]'s own doc)
/// — or [`Outcome::Skipped`] with reason [`SkipReason::OverlapsAnotherEdit`]: a genuinely
/// overlapping edit dropped by [`crate::update::dedup_applied_items`], not a failed fix attempt
/// — the surviving edit at the same span already achieves the write (spec 075 fix-cycle
/// finding: [`crate::update::plan_updates`] now calls `dedup_applied_items` on itself, per
/// FR-015, making this variant reachable from default-mode `update` for the first time; leaving
/// it out of this exemption list regressed a scenario that exited clean before that change) —
/// [`Outcome::Skipped`] with reason [`SkipReason::NotInGroup`], an update `--group` left out
/// on purpose — or [`Outcome::Skipped`] with reason [`SkipReason::VersionSelector`], a
/// version that is not in use, or [`SkipReason::ReplacementPin`], a go.mod `replace` target
/// that bulk updates never move.
/// `1` if at least one item is
/// [`Outcome::Skipped`] with reason [`SkipReason::NotSafelyEditable`],
/// [`Outcome::RequiresLockfileUpdate`], or [`Outcome::Unfixable`] — these represent something
/// the run *wanted* to fix but could not, unlike an operator-requested exclusion. `2`
/// (execution error — parse/write/TOCTOU/symlink/offline-gate failures) is set by the caller
/// before this function is ever reached; this function itself returns `2` only for a failed
/// lockfile regeneration (#1116), which still prints the plan report (FR-022 — a non-zero
/// exit here never implies the working tree is unmodified: a mixed run can exit `1` with real
/// edits already on disk).
///
/// **S3 amendment**: spec.md's own exit-code table (§5) originally listed *any* skip,
/// including `NotRequested`/`IgnoreRule`, under exit `1` — directly contradicting US-004's
/// stated acceptance criterion ("`tokio` is skipped, reported `skipped (ignore-rule)`, and
/// the run still exits `0` if every other selected dependency was applied"). This function
/// implements US-004's reading: an operator explicitly asking to skip something is not a
/// failure. spec.md §5 and `book/src/cli.md` are updated to match.
///
/// # Examples
///
/// ```
/// use deps_cli::exit::{EXIT_CLEAN, EXIT_POLICY_VIOLATION, update_exit_code};
/// use deps_cli::update::regen::{LockfileOutcome, NotApplicableReason};
/// use deps_cli::update::{UpdatePlan, UpdateRun};
///
/// let run = UpdateRun {
///     plan: UpdatePlan::default(),
///     lockfile: LockfileOutcome::NotApplicable(NotApplicableReason::NothingApplied),
/// };
/// assert_eq!(update_exit_code(&run), EXIT_CLEAN);
/// ```
#[must_use]
pub fn update_exit_code(run: &UpdateRun) -> i32 {
    if matches!(run.lockfile, LockfileOutcome::Failed(_)) {
        return EXIT_EXECUTION_ERROR;
    }
    let has_unresolved_item = run
        .plan
        .items
        .iter()
        .any(crate::update::PlannedUpdateItem::is_unresolved);
    if has_unresolved_item {
        EXIT_POLICY_VIOLATION
    } else {
        EXIT_CLEAN
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Category, CheckFinding, FailOnToken};
    use deps_core::EcosystemId;
    use deps_core::NetworkMode;
    use deps_core::diagnostic::Severity;
    use deps_core::position::Range;
    use std::path::PathBuf;

    fn finding(category: Category) -> CheckFinding {
        CheckFinding {
            ecosystem: EcosystemId::Cargo,
            manifest_path: PathBuf::from("Cargo.toml"),
            dependency_name: Some("serde".to_string()),
            requirement: None,
            kind: crate::report::kind_for(category),
            advisory_url: None,
            advisory: None,
            severity: Severity::Warning,
            range: Range::default(),
            message: "test".to_string(),
        }
    }

    fn online() -> OsvChecks {
        OsvChecks::resolve(true, NetworkMode::Online)
    }

    fn strict() -> FailOnPolicy {
        FailOnPolicy::from_tokens(&[FailOnToken::Unchecked])
    }

    #[test]
    fn test_unchecked_gate_fails_on_any_coverage_gap() {
        let report = CheckReport::default();
        for coverage in [OsvCoverage::new(1, 0), OsvCoverage::new(0, 1)] {
            assert_eq!(
                exit_code(
                    &report,
                    &strict(),
                    &coverage,
                    online(),
                    ExecutionOutcome::Clean
                ),
                EXIT_POLICY_VIOLATION
            );
        }
    }

    /// #1981: an unchecked lock alternative is a scan-incomplete gap for every lock presence, so
    /// `--fail-on unchecked` fails on it while the default categories stay clean.
    #[test]
    fn test_unchecked_gate_fails_on_unchecked_lock_alternatives() {
        use deps_core::osv::{LockPresence, ScanOutcome, SkipReason, VulnerabilityMap};
        use std::collections::HashSet;

        let mut map = VulnerabilityMap::new();
        map.insert(
            deps_core::test_util::vuln_key("minimist"),
            ScanOutcome::Skipped(SkipReason::LockAlternativesUnchecked),
        );
        for lock in [LockPresence::Found, LockPresence::Absent] {
            let coverage = OsvCoverage::from_vulnerabilities(Some(&map), lock, &HashSet::new());
            assert_eq!(
                coverage,
                OsvCoverage::default().with_lock_alternatives_unchecked(1)
            );
            assert_eq!(
                exit_code(
                    &CheckReport::default(),
                    &strict(),
                    &coverage,
                    online(),
                    ExecutionOutcome::Clean
                ),
                EXIT_POLICY_VIOLATION
            );
            assert_eq!(
                exit_code(
                    &CheckReport::default(),
                    &FailOnPolicy::default_categories(),
                    &coverage,
                    online(),
                    ExecutionOutcome::Clean
                ),
                EXIT_CLEAN
            );
        }
    }

    /// #2017: a vulnerable dependency whose overflow is only a lower bound trips
    /// `--fail-on unchecked` like a skipped one; the default categories stay clean.
    #[test]
    fn test_unchecked_gate_fails_on_vulnerable_lower_bound_overflow() {
        use deps_core::osv::{
            Capped, DependencyVulnerabilities, LockPresence, ScanOutcome, VulnerabilityMap,
        };
        use std::collections::HashSet;

        let mut map = VulnerabilityMap::new();
        map.insert(
            deps_core::test_util::vuln_key("lodash"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities::new(
                Capped::new(vec![], 0).with_total_as_lower_bound(),
            )),
        );
        let coverage =
            OsvCoverage::from_vulnerabilities(Some(&map), LockPresence::Found, &HashSet::new());
        let exit = |policy: &FailOnPolicy| {
            exit_code(
                &CheckReport::default(),
                policy,
                &coverage,
                online(),
                ExecutionOutcome::Clean,
            )
        };

        assert_eq!(exit(&strict()), EXIT_POLICY_VIOLATION);
        assert_eq!(exit(&FailOnPolicy::default_categories()), EXIT_CLEAN);
    }

    #[test]
    fn test_unchecked_gate_passes_with_full_coverage() {
        assert_eq!(
            exit_code(
                &CheckReport::default(),
                &strict(),
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_CLEAN
        );
    }

    #[test]
    fn test_coverage_gap_is_ignored_without_the_unchecked_token() {
        assert_eq!(
            exit_code(
                &CheckReport::default(),
                &FailOnPolicy::default_categories(),
                &OsvCoverage::new(3, 2),
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_CLEAN
        );
    }

    #[test]
    fn test_unchecked_gate_fails_when_osv_scanning_is_inactive() {
        for osv in [
            OsvChecks::resolve(false, NetworkMode::Online),
            OsvChecks::resolve(true, NetworkMode::Offline),
        ] {
            assert_eq!(
                exit_code(
                    &CheckReport::default(),
                    &strict(),
                    &OsvCoverage::default(),
                    osv,
                    ExecutionOutcome::Clean
                ),
                EXIT_POLICY_VIOLATION
            );
        }
    }

    #[test]
    fn test_query_failure_fails_vulnerable_gate_with_exit_one() {
        let failed = OsvCoverage::default().with_query_failed(1);
        for policy in [
            FailOnPolicy::default_categories(),
            FailOnPolicy::new(vec![Category::Vulnerable]),
            strict(),
        ] {
            assert_eq!(
                exit_code(
                    &CheckReport::default(),
                    &policy,
                    &failed,
                    online(),
                    ExecutionOutcome::Clean
                ),
                EXIT_POLICY_VIOLATION
            );
        }
    }

    #[test]
    fn test_query_failure_is_ignored_when_vulnerable_is_not_gated() {
        let failed = OsvCoverage::default().with_query_failed(1);
        assert_eq!(
            exit_code(
                &CheckReport::default(),
                &FailOnPolicy::new(vec![Category::Outdated]),
                &failed,
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_CLEAN
        );
    }

    #[test]
    fn test_execution_error_with_clean_policy_stays_two() {
        assert_eq!(
            exit_code(
                &CheckReport::default(),
                &FailOnPolicy::new(vec![Category::Outdated]),
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Failed
            ),
            EXIT_EXECUTION_ERROR
        );
    }

    /// `--fail-on unchecked` is additive: the default categories still fail the run.
    #[test]
    fn test_unchecked_gate_keeps_default_categories() {
        let report = CheckReport {
            findings: vec![finding(Category::Vulnerable)],
        };
        assert_eq!(
            exit_code(
                &report,
                &strict(),
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_POLICY_VIOLATION
        );
    }

    #[test]
    fn test_exit_code_clean_report_is_zero() {
        let report = CheckReport::default();
        let policy = FailOnPolicy::default_categories();
        assert_eq!(
            exit_code(
                &report,
                &policy,
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_CLEAN
        );
    }

    #[test]
    fn test_exit_code_policy_violation_is_one() {
        let report = CheckReport {
            findings: vec![finding(Category::Vulnerable)],
        };
        let policy = FailOnPolicy::default_categories();
        assert_eq!(
            exit_code(
                &report,
                &policy,
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_POLICY_VIOLATION
        );
    }

    /// #1766: `unknown-ref` fails the run only when selected, and then at any severity.
    #[test]
    fn test_exit_code_unknown_ref_fails_only_when_selected() {
        let mut hint = finding(Category::UnknownRef);
        hint.severity = deps_core::diagnostic::Severity::Hint;
        let report = CheckReport {
            findings: vec![hint],
        };
        assert_eq!(
            exit_code(
                &report,
                &FailOnPolicy::new(vec![Category::UnknownRef]),
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_POLICY_VIOLATION
        );
        assert_eq!(
            exit_code(
                &report,
                &FailOnPolicy::default_categories(),
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_CLEAN
        );
    }

    #[test]
    fn test_exit_code_non_failing_category_is_zero() {
        let report = CheckReport {
            findings: vec![finding(Category::Outdated)],
        };
        let policy = FailOnPolicy::default_categories();
        assert_eq!(
            exit_code(
                &report,
                &policy,
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Clean
            ),
            EXIT_CLEAN
        );
    }

    #[test]
    fn test_exit_code_execution_error_is_two() {
        let report = CheckReport::default();
        let policy = FailOnPolicy::default_categories();
        assert_eq!(
            exit_code(
                &report,
                &policy,
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Failed
            ),
            EXIT_EXECUTION_ERROR
        );
    }

    #[test]
    fn test_exit_code_execution_error_takes_precedence_over_clean_policy() {
        let report = CheckReport {
            findings: vec![finding(Category::Outdated)],
        };
        let policy = FailOnPolicy::default_categories();
        assert_eq!(
            exit_code(
                &report,
                &policy,
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Failed
            ),
            EXIT_EXECUTION_ERROR
        );
    }

    /// Regression test for S3 (spec 062 review): a real policy violation must win over an
    /// unrelated execution error, not be masked by it.
    #[test]
    fn test_exit_code_policy_violation_takes_precedence_over_execution_error() {
        let report = CheckReport {
            findings: vec![finding(Category::Vulnerable)],
        };
        let policy = FailOnPolicy::default_categories();
        assert_eq!(
            exit_code(
                &report,
                &policy,
                &OsvCoverage::default(),
                online(),
                ExecutionOutcome::Failed
            ),
            EXIT_POLICY_VIOLATION
        );
    }

    // --- update_exit_code (spec 068, S3) ---

    use crate::update::regen::NotApplicableReason;
    use crate::update::{PlannedUpdateItem, UnfixableReason, UpdatePlan};

    fn run_of(plan: &UpdatePlan) -> UpdateRun {
        UpdateRun {
            plan: plan.clone(),
            lockfile: LockfileOutcome::NotApplicable(NotApplicableReason::NothingApplied),
        }
    }
    use deps_core::edit::{ManifestEdit, UnplannableReason};

    fn update_item(outcome: Outcome) -> PlannedUpdateItem {
        PlannedUpdateItem {
            name: "serde".to_string(),
            current: crate::update::CurrentVersion::Resolved(deps_core::ConcreteVersion::from(
                "1.0.0",
            )),
            outcome,
            advisory_ids: Vec::new(),
            ignore_rule_overridden: false,
            gossip_excluded_version: None,
            cooldown_fallback: None,
            osv_sibling_match: None,
            release_age_note: None,
            dependency_kind: None,
            lockfile_fix: crate::update::LockfileFix::default(),
            declared_path: None,
        }
    }

    fn applied() -> Outcome {
        Outcome::Applied {
            edit: ManifestEdit {
                range: Range::default(),
                new_text: "1.2.0".to_string(),
            },
            target: deps_core::ConcreteVersion::from("1.2.0"),
        }
    }

    #[test]
    fn test_update_exit_code_empty_plan_is_clean() {
        assert_eq!(
            update_exit_code(&run_of(&UpdatePlan::default())),
            EXIT_CLEAN
        );
    }

    #[test]
    fn test_update_exit_code_all_applied_is_clean() {
        let plan = UpdatePlan {
            items: vec![update_item(applied()), update_item(applied())],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_CLEAN);
    }

    /// US-004: an ignore-rule skip alone must not fail the run.
    #[test]
    fn test_update_exit_code_ignore_rule_skip_alone_is_clean() {
        let plan = UpdatePlan {
            items: vec![
                update_item(applied()),
                update_item(Outcome::Skipped {
                    reason: SkipReason::IgnoreRule,
                    target: None,
                }),
            ],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_CLEAN);
    }

    /// US-002: a `--package` exclusion alone must not fail the run.
    #[test]
    fn test_update_exit_code_not_requested_skip_alone_is_clean() {
        let plan = UpdatePlan {
            items: vec![
                update_item(applied()),
                update_item(Outcome::Skipped {
                    reason: SkipReason::NotRequested,
                    target: None,
                }),
            ],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_CLEAN);
    }

    #[test]
    fn test_update_exit_code_not_safely_editable_skip_is_policy_violation() {
        let plan = UpdatePlan {
            items: vec![update_item(Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(crate::update::NotEditable::Unplannable(
                    UnplannableReason::NonLiteralSpan,
                )),
                target: None,
            })],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_POLICY_VIOLATION);
    }

    #[test]
    fn test_update_exit_code_requires_lockfile_update_is_policy_violation() {
        let plan = UpdatePlan {
            items: vec![update_item(Outcome::RequiresLockfileUpdate {
                target: deps_core::ConcreteVersion::from("1.2.0"),
                ecosystem: deps_core::EcosystemId::Cargo,
            })],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_POLICY_VIOLATION);
    }

    #[test]
    fn test_update_exit_code_unfixable_is_policy_violation() {
        let plan = UpdatePlan {
            items: vec![update_item(Outcome::Unfixable(
                UnfixableReason::FetchFailedOrAbsent,
            ))],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_POLICY_VIOLATION);
    }

    /// Issue #1525: an automatic freshness-cooldown pause is a policy-driven exclusion, not a
    /// failed fix attempt — must not fail the run any more than `NotRequested`/`IgnoreRule` do.
    #[test]
    fn test_update_exit_code_within_freshness_cooldown_skip_alone_is_clean() {
        let plan = UpdatePlan {
            items: vec![
                update_item(applied()),
                update_item(Outcome::Skipped {
                    reason: SkipReason::WithinFreshnessCooldown,
                    target: None,
                }),
            ],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_CLEAN);
    }

    /// Spec 075 fix-cycle (code review): a genuinely overlapping edit dropped by
    /// `dedup_applied_items` is not a failed fix attempt — the surviving edit at the same span
    /// already achieves the write. Regression guard: `plan_updates` now calls
    /// `dedup_applied_items` on itself (FR-015), making this variant reachable from
    /// default-mode `update` for the first time; before that change the dropped item never
    /// became a `PlannedUpdateItem` at all, so this scenario always exited clean.
    #[test]
    fn test_update_exit_code_overlaps_another_edit_skip_alone_is_clean() {
        let plan = UpdatePlan {
            items: vec![
                update_item(applied()),
                update_item(Outcome::Skipped {
                    reason: SkipReason::OverlapsAnotherEdit,
                    target: None,
                }),
            ],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_CLEAN);
    }

    #[test]
    fn test_update_exit_code_mixed_applied_and_operator_skips_is_clean() {
        let plan = UpdatePlan {
            items: vec![
                update_item(applied()),
                update_item(Outcome::Skipped {
                    reason: SkipReason::NotRequested,
                    target: None,
                }),
                update_item(Outcome::Skipped {
                    reason: SkipReason::IgnoreRule,
                    target: None,
                }),
            ],
        };
        assert_eq!(update_exit_code(&run_of(&plan)), EXIT_CLEAN);
    }
}
