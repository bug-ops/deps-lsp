//! Fan-out of a [`ScanTarget`] into several OSV queries: its lock-file alternatives (#1981) and
//! the case alias of its package name (#2588).
//!
//! A lock file can hold several entries that satisfy one dependency's requirement, and it
//! cannot say which one the package manager installed. [`expand`] turns each alternative into an
//! internal sub-target under a synthetic key, and [`merge`] folds the sub-outcomes back into one
//! outcome per real key, so no synthetic key ever reaches a caller.
//!
//! [`expand_case_aliases`] and [`merge_case_aliases`] do the same for a name OSV.dev matches
//! case-sensitively while its host does not. They run inside the lock fan-out, so every lock
//! alternative is asked under every spelling.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::types::{
    Advisory, AlternativeCoverage, Capped, DependencyVulnerabilities, MatchOrigin, MatchedTags,
    OsvId, OsvPackageName, OsvVersion, ScanOutcome, ScanTarget, SiblingMatches, SkipReason,
    TotalBound, VulnKey, VulnSeverity, VulnerabilityMap,
};
use super::{LockPresence, MAX_ADVISORY_RECORDS, MAX_LOCK_ALTERNATIVES};
use crate::ConcreteVersion;

/// The sub-targets one real target fanned out into.
pub(super) struct Fan {
    key: VulnKey,
    version: OsvVersion,
    alternatives: Vec<(VulnKey, ConcreteVersion)>,
    coverage: AlternativeCoverage,
}

/// Returns `targets` followed by one sub-target per scanned lock alternative, plus the
/// bookkeeping [`merge`] needs. Only the first target per key fans out, as duplicate keys share
/// one result.
pub(super) fn expand(targets: &[ScanTarget]) -> (Vec<ScanTarget>, Vec<Fan>) {
    let mut expanded = targets.to_vec();
    let mut fans = Vec::new();
    let mut seen: HashSet<&VulnKey> = HashSet::with_capacity(targets.len());
    for target in targets {
        if target.lock_alternatives().is_empty() || !seen.insert(&target.key) {
            continue;
        }
        let scanned = target
            .lock_alternatives()
            .iter()
            .take(MAX_LOCK_ALTERNATIVES)
            .enumerate();
        let mut alternatives = Vec::new();
        for (index, alternative) in scanned {
            let key = target.key.lock_alternative(index);
            expanded.push(target.lock_alternative_target(key.clone(), alternative));
            alternatives.push((key, alternative.display_version().clone()));
        }
        fans.push(Fan {
            key: target.key.clone(),
            version: target.version.clone(),
            alternatives,
            coverage: target.alternative_coverage(),
        });
    }
    (expanded, fans)
}

/// Replaces each fanned-out key's outcome in `outcomes` with the merge of its sub-outcomes and
/// drops every synthetic key.
pub(super) fn merge(outcomes: &mut VulnerabilityMap, fans: Vec<Fan>) {
    for fan in fans {
        let alternatives = fan
            .alternatives
            .into_iter()
            .map(|(key, version)| {
                let outcome = outcomes
                    .remove(&key)
                    .unwrap_or(ScanOutcome::Skipped(SkipReason::QueryFailed));
                (version, outcome)
            })
            .collect();
        let primary = outcomes
            .remove(&fan.key)
            .unwrap_or(ScanOutcome::Skipped(SkipReason::QueryFailed));
        outcomes.insert(
            fan.key,
            merge_outcomes(primary, &fan.version, alternatives, fan.coverage),
        );
    }
}

/// One key that was also queried under other spellings of its name.
pub(super) struct AliasFan {
    key: VulnKey,
    alias_keys: Vec<VulnKey>,
    version: OsvVersion,
}

/// Appends one sub-target per other spelling of a target's name (its own case alias, then
/// `published(name)`), plus the bookkeeping [`merge_case_aliases`] needs. Only the first target
/// per key fans out.
pub(super) fn expand_case_aliases<'a>(
    targets: &mut Vec<ScanTarget>,
    published: impl Fn(&OsvPackageName) -> &'a [OsvPackageName],
) -> Vec<AliasFan> {
    let mut seen: HashSet<VulnKey> = HashSet::with_capacity(targets.len());
    let mut aliased = Vec::new();
    let mut fans = Vec::new();
    for target in targets.iter() {
        if !seen.insert(target.key.clone()) {
            continue;
        }
        let written = target.osv_name.name();
        let mut spellings: Vec<&OsvPackageName> = Vec::new();
        for spelling in target.case_alias().into_iter().chain(published(written)) {
            if spelling != written && !spellings.contains(&spelling) {
                spellings.push(spelling);
            }
        }
        if spellings.is_empty() {
            continue;
        }
        let mut alias_keys = Vec::with_capacity(spellings.len());
        for (index, spelling) in spellings.into_iter().enumerate() {
            let alias_key = target.key.case_alias(index);
            aliased.push(target.case_alias_target(alias_key.clone(), spelling.clone()));
            alias_keys.push(alias_key);
        }
        fans.push(AliasFan {
            key: target.key.clone(),
            alias_keys,
            version: target.version.clone(),
        });
    }
    targets.append(&mut aliased);
    fans
}

/// Replaces each aliased key's outcome with the merge of every spelling's and drops the
/// synthetic keys.
pub(super) fn merge_case_aliases(outcomes: &mut VulnerabilityMap, fans: Vec<AliasFan>) {
    for fan in fans {
        let mut take = |key: &VulnKey| {
            outcomes
                .remove(key)
                .unwrap_or(ScanOutcome::Skipped(SkipReason::QueryFailed))
        };
        let merged = fan
            .alias_keys
            .iter()
            .fold(take(&fan.key), |merged, alias_key| {
                merge_spellings(merged, take(alias_key), &fan.version)
            });
        outcomes.insert(fan.key, merged);
    }
}

/// Merges the answers for the name as written (or the merge so far) and for one other
/// spelling.
///
/// Any `Vulnerable` answer wins, as the union of advisories, marked incomplete with the reason
/// the other was skipped. Otherwise a skip wins over `Clean` (a failed query first, then the
/// written name's reason), so the dependency is clean only if both spellings are.
fn merge_spellings(written: ScanOutcome, alias: ScanOutcome, version: &OsvVersion) -> ScanOutcome {
    use ScanOutcome::{Clean, Skipped, Vulnerable};
    match (written, alias) {
        (Vulnerable(written), Vulnerable(alias)) => Vulnerable(union_advisories(
            Some(&written),
            &[(None, alias)],
            version,
            TotalBound::Exact,
        )),
        // Kept as is rather than re-unioned, which would drop its sibling-tag attribution.
        (Vulnerable(mut dv), other) | (other, Vulnerable(mut dv)) => {
            if let Skipped(reason) = other {
                dv.advisories = dv.advisories.with_bound(TotalBound::AtLeast(Some(reason)));
            }
            Vulnerable(dv)
        }
        (Skipped(_), Skipped(SkipReason::QueryFailed)) => Skipped(SkipReason::QueryFailed),
        (Skipped(reason), _) | (Clean, Skipped(reason)) => Skipped(reason),
        (Clean, Clean) => Clean,
    }
}

/// Merges the primary's outcome with its alternatives' (lowest version first).
///
/// In order:
/// 1. Any `Vulnerable` sub-outcome wins: the result is the deduplicated union of advisories,
///    and an advisory only an alternative matched carries [`MatchOrigin::LockEntry`] tags. The
///    list is marked incomplete when any other sub-outcome was skipped or alternatives
///    were truncated.
/// 2. Otherwise a failed query of any sub-outcome is [`SkipReason::QueryFailed`], so a caller
///    that must not act on an unanswered scan can see it.
/// 3. Otherwise a skipped primary keeps its own reason.
/// 4. Otherwise the first skipped alternative's reason stands when it is a coverage gap, else
///    [`SkipReason::LockAlternativesUnchecked`], so a structural reason cannot make the
///    dependency vanish from both "clean" and "unchecked".
/// 5. Otherwise overflow alone is [`SkipReason::LockAlternativesUnchecked`]; it only ever turns
///    a clean answer into a skip.
fn merge_outcomes(
    primary: ScanOutcome,
    primary_version: &OsvVersion,
    alternatives: Vec<(ConcreteVersion, ScanOutcome)>,
    coverage: AlternativeCoverage,
) -> ScanOutcome {
    let overflowed = coverage == AlternativeCoverage::Truncated;
    let mut primary_vulnerable = None;
    let mut primary_skip = None;
    match primary {
        ScanOutcome::Clean => {}
        ScanOutcome::Vulnerable(dv) => primary_vulnerable = Some(dv),
        ScanOutcome::Skipped(reason) => primary_skip = Some(reason),
    }
    let mut vulnerable_alternatives = Vec::new();
    let mut first_alternative_skip = None;
    let mut unanswered = primary_skip.map_or(TotalBound::Exact, |reason| {
        TotalBound::AtLeast(Some(reason))
    });
    if overflowed {
        unanswered = unanswered.merge(TotalBound::AtLeast(None));
    }
    for (version, outcome) in alternatives {
        match outcome {
            ScanOutcome::Clean => {}
            ScanOutcome::Vulnerable(dv) => vulnerable_alternatives.push((Some(version), dv)),
            ScanOutcome::Skipped(reason) => {
                first_alternative_skip.get_or_insert(reason);
                unanswered = unanswered.merge(TotalBound::AtLeast(Some(reason)));
            }
        }
    }

    if primary_vulnerable.is_none() && vulnerable_alternatives.is_empty() {
        if unanswered == TotalBound::AtLeast(Some(SkipReason::QueryFailed)) {
            return ScanOutcome::Skipped(SkipReason::QueryFailed);
        }
        return match (primary_skip, first_alternative_skip, overflowed) {
            (Some(reason), _, _) => ScanOutcome::Skipped(reason),
            (None, Some(reason), _) => ScanOutcome::Skipped(
                reason
                    .coverage_gap(LockPresence::Found)
                    .map_or(SkipReason::LockAlternativesUnchecked, |_| reason),
            ),
            (None, None, true) => ScanOutcome::Skipped(SkipReason::LockAlternativesUnchecked),
            (None, None, false) => ScanOutcome::Clean,
        };
    }

    ScanOutcome::Vulnerable(union_advisories(
        primary_vulnerable.as_ref(),
        &vulnerable_alternatives,
        primary_version,
        unanswered,
    ))
}

/// Unions the advisories of `primary` and `others`, tagging those only a lock entry matched. An
/// entry of `others` without a version (a case alias) is not tagged, and its record of an
/// advisory already listed is merged into it. The result's bound covers every input's and
/// `unanswered`.
fn union_advisories(
    primary: Option<&DependencyVulnerabilities>,
    others: &[(Option<ConcreteVersion>, DependencyVulnerabilities)],
    primary_version: &OsvVersion,
    unanswered: TotalBound,
) -> DependencyVulnerabilities {
    let primary_ids: HashSet<&OsvId> = primary
        .into_iter()
        .flat_map(|dv| dv.advisories.items())
        .map(|advisory| advisory.id())
        .collect();
    let mut advisories: Vec<Arc<Advisory>> = Vec::new();
    let mut seen: HashSet<OsvId> = HashSet::new();
    let mut alternative_only: HashMap<OsvId, Vec<ConcreteVersion>> = HashMap::new();
    let mut unfetched = 0usize;
    let bound = primary
        .into_iter()
        .chain(others.iter().map(|(_, dv)| dv))
        .fold(unanswered, |bound, dv| bound.merge(dv.advisories.bound()));

    if let Some(dv) = primary {
        unfetched += dv.advisories.remaining();
        for advisory in dv.advisories.items() {
            if seen.insert(advisory.id().clone()) {
                advisories.push(Arc::clone(advisory));
            }
        }
    }
    for (version, dv) in others {
        unfetched += dv.advisories.remaining();
        for advisory in dv.advisories.items() {
            if let Some(version) = version
                && !primary_ids.contains(advisory.id())
            {
                alternative_only
                    .entry(advisory.id().clone())
                    .or_default()
                    .push(version.clone());
            }
            if seen.insert(advisory.id().clone()) {
                advisories.push(Arc::clone(advisory));
            } else if version.is_none()
                && let Some(listed) = advisories.iter_mut().find(|a| a.id() == advisory.id())
            {
                *listed = Arc::new(listed.merged_with_spelling(advisory));
            }
        }
    }

    let total = advisories.len() + unfetched;
    advisories.sort_by_key(|advisory| advisory.severity != VulnSeverity::Malicious);
    advisories.truncate(MAX_ADVISORY_RECORDS);

    let mut matches = SiblingMatches::new(primary_version.clone());
    for advisory in &advisories {
        if let Some(versions) = alternative_only.remove(advisory.id())
            && let Some(tags) = MatchedTags::from_versions(MatchOrigin::LockEntry, versions)
        {
            matches.insert(advisory.id().clone(), tags);
        }
    }
    let counted = Capped::new(advisories, total).with_bound(bound);
    let merged = DependencyVulnerabilities::new(counted);
    if matches.is_empty() {
        merged
    } else {
        merged.with_sibling_matches(matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::types::OsvVulnRecord;
    use crate::osv::{AffectsVersion, OsvEcosystem, OsvPackageName, OsvQueryName};
    use std::assert_matches;

    fn vulnerable(ids: &[&str]) -> ScanOutcome {
        let advisories: Vec<Arc<Advisory>> = ids
            .iter()
            .map(|id| {
                Arc::new(
                    Advisory::new(
                        (*id).to_string(),
                        "2023-01-01T00:00:00Z".into(),
                        VulnSeverity::High,
                    )
                    .unwrap(),
                )
            })
            .collect();
        let total = advisories.len();
        ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
            advisories, total,
        )))
    }

    fn merged(
        primary: ScanOutcome,
        alternatives: Vec<(&str, ScanOutcome)>,
        overflowed: bool,
    ) -> ScanOutcome {
        let alternatives = alternatives
            .into_iter()
            .map(|(v, outcome)| (ConcreteVersion::new(v), outcome))
            .collect();
        merge_outcomes(
            primary,
            &OsvVersion::new("1.2.8"),
            alternatives,
            if overflowed {
                AlternativeCoverage::Truncated
            } else {
                AlternativeCoverage::Complete
            },
        )
    }

    fn dv(outcome: &ScanOutcome) -> &DependencyVulnerabilities {
        match outcome {
            ScanOutcome::Vulnerable(dv) => dv,
            other => panic!("expected Vulnerable, got {other:?}"),
        }
    }

    fn skip(outcome: &ScanOutcome) -> SkipReason {
        match outcome {
            ScanOutcome::Skipped(reason) => *reason,
            other => panic!("expected Skipped, got {other:?}"),
        }
    }

    fn ids(outcome: &ScanOutcome) -> Vec<&str> {
        dv(outcome)
            .advisories
            .items()
            .iter()
            .map(|a| a.id().as_str())
            .collect()
    }

    fn names(tags: &MatchedTags) -> Vec<&str> {
        tags.iter().map(ConcreteVersion::as_str).collect()
    }

    #[test]
    fn a_union_past_the_record_cap_keeps_confirmed_malware() {
        let listed: Vec<String> = (0..MAX_ADVISORY_RECORDS)
            .map(|i| format!("ADV-{i:02}"))
            .collect();
        let listed: Vec<&str> = listed.iter().map(String::as_str).collect();
        let malware = Advisory::new(
            "MAL-1".to_string(),
            "2023-01-01T00:00:00Z".into(),
            VulnSeverity::Malicious,
        )
        .unwrap();
        let malware = ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
            vec![Arc::new(malware)],
            1,
        )));

        let outcome = merged(vulnerable(&listed), vec![("1.2.5", malware)], false);

        assert!(ids(&outcome).contains(&"MAL-1"));
        assert_eq!(dv(&outcome).advisories.total(), MAX_ADVISORY_RECORDS + 1);
    }

    #[test]
    fn clean_everywhere_is_clean() {
        let outcome = merged(
            ScanOutcome::Clean,
            vec![("1.2.5", ScanOutcome::Clean)],
            false,
        );
        assert_matches!(outcome, ScanOutcome::Clean);
    }

    #[test]
    fn advisory_only_an_alternative_matched_carries_lock_entry_tags() {
        let outcome = merged(
            ScanOutcome::Clean,
            vec![("1.2.5", vulnerable(&["GHSA-aaaa-bbbb-cccc"]))],
            false,
        );

        let id = crate::test_util::osv_id("GHSA-aaaa-bbbb-cccc");
        let tags = dv(&outcome)
            .sibling_match(&id)
            .expect("alternative-only match");
        assert_eq!(tags.origin(), MatchOrigin::LockEntry);
        assert_eq!(names(tags), ["1.2.5"]);
        assert!(dv(&outcome).advisories.is_complete());
        assert_eq!(
            dv(&outcome).sibling_only_tags().map(|t| t.origin()),
            Some(MatchOrigin::LockEntry)
        );
    }

    #[test]
    fn advisory_matching_primary_and_alternative_is_deduplicated_without_a_lock_entry_note() {
        let outcome = merged(
            vulnerable(&["GHSA-aaaa-bbbb-cccc"]),
            vec![
                (
                    "1.2.5",
                    vulnerable(&["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]),
                ),
                ("1.2.6", vulnerable(&["GHSA-dddd-eeee-ffff"])),
            ],
            false,
        );

        assert_eq!(
            ids(&outcome),
            ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]
        );
        let shared = crate::test_util::osv_id("GHSA-aaaa-bbbb-cccc");
        assert!(dv(&outcome).sibling_match(&shared).is_none());
        let only = crate::test_util::osv_id("GHSA-dddd-eeee-ffff");
        let tags = dv(&outcome).sibling_match(&only).unwrap();
        assert_eq!(names(tags), ["1.2.5", "1.2.6"]);
    }

    #[test]
    fn vulnerable_primary_with_a_failed_alternative_stays_vulnerable_but_incomplete() {
        let outcome = merged(
            vulnerable(&["GHSA-aaaa-bbbb-cccc"]),
            vec![("1.2.5", ScanOutcome::Skipped(SkipReason::QueryFailed))],
            false,
        );

        assert_eq!(ids(&outcome), ["GHSA-aaaa-bbbb-cccc"]);
        assert!(!dv(&outcome).advisories.is_complete());
    }

    #[test]
    fn failed_alternative_keeps_the_known_total_and_reports_a_lower_bound() {
        let outcome = merged(
            vulnerable(&["GHSA-aaaa-bbbb-cccc"]),
            vec![("1.2.5", ScanOutcome::Skipped(SkipReason::QueryFailed))],
            false,
        );

        let advisories = &dv(&outcome).advisories;
        assert_eq!(advisories.total(), 1);
        assert_eq!(
            advisories.overflow(),
            Some(crate::osv::AdvisoryCount::AtLeast(0))
        );
    }

    #[test]
    fn fully_scanned_alternatives_report_an_exact_count() {
        let outcome = merged(vulnerable(&["GHSA-aaaa-bbbb-cccc"]), vec![], false);
        assert_eq!(dv(&outcome).advisories.overflow(), None);
    }

    #[test]
    fn clean_primary_with_a_failed_alternative_is_query_failed() {
        let outcome = merged(
            ScanOutcome::Clean,
            vec![("1.2.5", ScanOutcome::Skipped(SkipReason::QueryFailed))],
            false,
        );
        assert_eq!(skip(&outcome), SkipReason::QueryFailed);
    }

    #[test]
    fn clean_primary_with_a_structurally_skipped_alternative_is_lock_alternatives_unchecked() {
        let outcome = merged(
            ScanOutcome::Clean,
            vec![(
                "1.2.5",
                ScanOutcome::Skipped(SkipReason::UnmatchableVersion),
            )],
            false,
        );
        assert_eq!(skip(&outcome), SkipReason::LockAlternativesUnchecked);
    }

    #[test]
    fn skipped_primary_keeps_its_own_reason() {
        let outcome = merged(
            ScanOutcome::Skipped(SkipReason::Truncated),
            vec![(
                "1.2.5",
                ScanOutcome::Skipped(SkipReason::InvalidAdvisoryRecord),
            )],
            false,
        );
        assert_eq!(skip(&outcome), SkipReason::Truncated);
    }

    #[test]
    fn first_skipped_alternative_in_version_order_decides() {
        let outcome = merged(
            ScanOutcome::Clean,
            vec![
                ("1.2.3", ScanOutcome::Skipped(SkipReason::Truncated)),
                (
                    "1.2.5",
                    ScanOutcome::Skipped(SkipReason::InvalidAdvisoryRecord),
                ),
            ],
            false,
        );
        assert_eq!(skip(&outcome), SkipReason::Truncated);
    }

    #[test]
    fn a_failed_query_of_any_locked_version_is_not_hidden_by_another_skip() {
        let truncated = || ScanOutcome::Skipped(SkipReason::Truncated);
        let failed = || ScanOutcome::Skipped(SkipReason::QueryFailed);

        for (primary, alternatives) in [
            (truncated(), vec![("1.2.5", failed())]),
            (failed(), vec![("1.2.5", truncated())]),
            (
                ScanOutcome::Clean,
                vec![("1.2.3", truncated()), ("1.2.5", failed())],
            ),
        ] {
            let outcome = merged(primary, alternatives, true);
            assert_eq!(skip(&outcome), SkipReason::QueryFailed);
        }
    }

    #[test]
    fn overflow_turns_clean_into_unchecked() {
        let outcome = merged(
            ScanOutcome::Clean,
            vec![("1.2.5", ScanOutcome::Clean)],
            true,
        );
        assert_eq!(skip(&outcome), SkipReason::LockAlternativesUnchecked);
    }

    #[test]
    fn overflow_never_overrides_vulnerable() {
        let outcome = merged(
            ScanOutcome::Clean,
            vec![("1.2.5", vulnerable(&["GHSA-aaaa-bbbb-cccc"]))],
            true,
        );
        assert_eq!(ids(&outcome), ["GHSA-aaaa-bbbb-cccc"]);
        assert!(!dv(&outcome).advisories.is_complete());
    }

    fn target_with_alternatives(count: usize, coverage: AlternativeCoverage) -> ScanTarget {
        let versions: Vec<ConcreteVersion> = (0..count)
            .map(|n| ConcreteVersion::new(format!("1.0.{n}")))
            .collect();
        let in_use = crate::lsp_helpers::InUseVersions::for_test_with_alternative_coverage(
            ConcreteVersion::new("2.0.0"),
            versions,
            coverage,
        );
        ScanTarget::from_native(
            crate::test_util::vuln_key("pkg"),
            OsvQueryName::Confirmed(OsvPackageName::new("pkg").unwrap()),
            ConcreteVersion::new("2.0.0"),
            &crate::test_util::StubFormatter::DEFAULT,
        )
        .with_lock_alternatives(&in_use, &crate::test_util::StubFormatter::DEFAULT)
    }

    #[test]
    fn expand_scans_every_listed_alternative_and_truncation_turns_clean_into_unchecked() {
        let target =
            target_with_alternatives(MAX_LOCK_ALTERNATIVES, AlternativeCoverage::Truncated);
        let (expanded, fans) = expand(std::slice::from_ref(&target));

        assert_eq!(expanded.len(), 1 + MAX_LOCK_ALTERNATIVES);
        assert_eq!(fans.len(), 1);
        let distinct: HashSet<&VulnKey> = expanded.iter().map(|t| &t.key).collect();
        assert_eq!(distinct.len(), expanded.len());

        let mut outcomes: VulnerabilityMap = expanded
            .iter()
            .map(|t| (t.key.clone(), ScanOutcome::Clean))
            .collect();
        merge(&mut outcomes, fans);

        assert_eq!(outcomes.len(), 1);
        assert_eq!(
            skip(&outcomes[&target.key]),
            SkipReason::LockAlternativesUnchecked
        );
    }

    #[test]
    fn expand_fans_out_only_the_first_target_of_a_duplicate_key() {
        let target = target_with_alternatives(2, AlternativeCoverage::Complete);
        let (expanded, fans) = expand(&[target.clone(), target]);

        assert_eq!(expanded.len(), 2 + 2);
        assert_eq!(fans.len(), 1);
    }

    fn spellings(written: ScanOutcome, alias: ScanOutcome) -> ScanOutcome {
        merge_spellings(written, alias, &OsvVersion::new("1.0.0"))
    }

    #[test]
    fn case_alias_skip_wins_over_clean_from_either_spelling() {
        let failed = || ScanOutcome::Skipped(SkipReason::QueryFailed);
        let written_failed = spellings(failed(), ScanOutcome::Clean);
        let alias_failed = spellings(ScanOutcome::Clean, failed());

        assert_eq!(skip(&written_failed), SkipReason::QueryFailed);
        assert_eq!(skip(&alias_failed), SkipReason::QueryFailed);
        assert_matches!(
            spellings(ScanOutcome::Clean, ScanOutcome::Clean),
            ScanOutcome::Clean
        );
    }

    #[test]
    fn case_alias_advisories_are_unioned_without_lock_entry_tags() {
        let outcome = spellings(
            vulnerable(&["GHSA-aaaa-bbbb-cccc"]),
            vulnerable(&["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]),
        );

        assert_eq!(
            ids(&outcome),
            ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]
        );
        assert!(!dv(&outcome).has_sibling_matches());
        assert!(dv(&outcome).advisories.is_complete());
    }

    #[test]
    fn a_hit_under_one_spelling_keeps_its_sibling_tag_attribution() {
        let id = crate::test_util::osv_id("GHSA-aaaa-bbbb-cccc");
        let tagged = || match vulnerable(&["GHSA-aaaa-bbbb-cccc"]) {
            ScanOutcome::Vulnerable(found) => {
                ScanOutcome::Vulnerable(found.with_sibling_matches_for_test(
                    OsvVersion::new("1.0.0"),
                    [(
                        id.clone(),
                        MatchedTags::new(ConcreteVersion::new("v1.0.1"), vec![]),
                    )],
                ))
            }
            other => other,
        };

        for outcome in [
            spellings(tagged(), ScanOutcome::Clean),
            spellings(ScanOutcome::Clean, tagged()),
        ] {
            assert!(dv(&outcome).sibling_match(&id).is_some());
            assert!(dv(&outcome).advisories.is_complete());
        }
    }

    #[test]
    fn a_failed_query_under_either_spelling_stays_visible() {
        let failed = || ScanOutcome::Skipped(SkipReason::QueryFailed);
        let truncated = || ScanOutcome::Skipped(SkipReason::Truncated);
        assert_eq!(
            skip(&spellings(truncated(), failed())),
            SkipReason::QueryFailed
        );

        let hit = || vulnerable(&["GHSA-aaaa-bbbb-cccc"]);
        for aliased in [spellings(hit(), failed()), spellings(failed(), hit())] {
            assert_eq!(
                dv(&aliased).advisories.unanswered(),
                Some(SkipReason::QueryFailed)
            );
            let locked = merged(aliased, vec![("1.2.5", truncated())], false);
            assert_eq!(
                dv(&locked).advisories.unanswered(),
                Some(SkipReason::QueryFailed)
            );
        }
        let lock_only = merged(ScanOutcome::Clean, vec![("1.2.5", hit())], true);
        assert_eq!(dv(&lock_only).advisories.unanswered(), None);
    }

    #[test]
    fn one_advisory_under_both_spellings_keeps_both_fixes_and_ranges() {
        let name = OsvPackageName::new("github.com/A/b").unwrap();
        let record = |fixed: &str| {
            let record: OsvVulnRecord = serde_json::from_str(&format!(
                r#"{{"id":"GHSA-aaaa-bbbb-cccc","modified":"2023-01-01T00:00:00Z",
                "affected":[{{"ranges":[{{"type":"SEMVER",
                "events":[{{"introduced":"0"}},{{"fixed":"{fixed}"}}]}}]}}]}}"#
            ))
            .unwrap();
            let advisory = record.into_advisory(&name, OsvEcosystem::Go).unwrap();
            ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
                vec![Arc::new(advisory)],
                1,
            )))
        };

        let outcome = spellings(record("1.0.0"), record("2.0.0"));

        let advisory = &dv(&outcome).advisories.items()[0];
        assert_eq!(
            advisory.fixed_versions,
            [OsvVersion::new("1.0.0"), OsvVersion::new("2.0.0")]
        );
        assert_eq!(
            advisory
                .affected_ranges_for(&name, OsvEcosystem::Go)
                .affects(&OsvVersion::new("1.5.0")),
            AffectsVersion::Yes
        );
    }

    #[test]
    fn case_alias_failure_keeps_a_hit_but_marks_it_incomplete_through_the_lock_merge() {
        let aliased = spellings(
            vulnerable(&["GHSA-aaaa-bbbb-cccc"]),
            ScanOutcome::Skipped(SkipReason::QueryFailed),
        );
        assert!(!dv(&aliased).advisories.is_complete());

        let outcome = merged(aliased, vec![("1.2.5", ScanOutcome::Clean)], false);
        assert!(!dv(&outcome).advisories.is_complete());
    }
}
