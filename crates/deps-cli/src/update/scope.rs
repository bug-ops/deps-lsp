//! `deps-cli update --only`: keeps the plan to one semver level.

use deps_core::edit::{UpdateKind, UpdateScope};

use super::{Outcome, PlannedUpdateItem, SkipReason};

/// Demotes every `Applied` item outside `scope` to a skip.
///
/// An update classified outside `scope` becomes [`SkipReason::OutsideScope`]; one whose size
/// could not be determined becomes [`SkipReason::UnclassifiedUpdate`] under any narrowed scope.
/// Other outcomes are left alone: only an `Applied` edit would be written, and an item that
/// already is skipped or needs a lock file change keeps its own, more specific, explanation.
///
/// # Examples
///
/// ```
/// use deps_cli::update::scope::demote_outside_scope;
/// use deps_core::edit::UpdateScope;
///
/// let mut items = Vec::new();
/// demote_outside_scope(&mut items, UpdateScope::Patch);
/// assert!(items.is_empty());
/// ```
pub fn demote_outside_scope(items: &mut [PlannedUpdateItem], scope: UpdateScope) {
    for item in items {
        let Outcome::Applied { target, .. } = &item.outcome else {
            continue;
        };
        let kind = item.current.update_kind_to(target);
        if scope.admits(kind) {
            continue;
        }
        let reason = match kind {
            UpdateKind::Unknown => SkipReason::UnclassifiedUpdate,
            UpdateKind::Major | UpdateKind::Minor | UpdateKind::Patch => SkipReason::OutsideScope,
        };
        item.outcome = Outcome::Skipped {
            reason,
            target: Some(target.clone()),
        };
    }
}

#[cfg(test)]
mod tests {
    use deps_core::edit::{ManifestEdit, UpdateScope};
    use deps_core::position::Range;
    use deps_core::{ConcreteVersion, VersionReq};

    use super::*;
    use crate::update::{CurrentVersion, IgnoreRuleOverride};

    fn applied(current: CurrentVersion, target: &str) -> PlannedUpdateItem {
        PlannedUpdateItem::new(
            "dep".to_owned(),
            current,
            Outcome::Applied {
                edit: ManifestEdit {
                    range: Range::default(),
                    new_text: target.to_owned(),
                },
                target: ConcreteVersion::from(target),
            },
            Vec::new(),
            IgnoreRuleOverride::NotOverridden,
            None,
            None,
        )
    }

    fn resolved(version: &str) -> CurrentVersion {
        CurrentVersion::Resolved(ConcreteVersion::from(version))
    }

    fn outcomes(scope: UpdateScope) -> Vec<Option<SkipReason>> {
        let mut items = vec![
            applied(resolved("1.0.0"), "1.0.1"),
            applied(resolved("1.0.0"), "1.1.0"),
            applied(resolved("1.0.0"), "2.0.0"),
            applied(CurrentVersion::Declared(VersionReq::new("^1.0")), "1.0.1"),
            applied(resolved("1.0.0"), "1.0.1"),
        ];
        demote_outside_scope(&mut items, scope);
        items
            .into_iter()
            .map(|item| match item.outcome {
                Outcome::Skipped { reason, .. } => Some(reason),
                Outcome::Applied { .. } => None,
                other => panic!("unexpected outcome {other:?}"),
            })
            .collect()
    }

    #[test]
    fn all_keeps_every_applied_item() {
        assert_eq!(outcomes(UpdateScope::All), [None; 5]);
    }

    #[test]
    fn patch_keeps_only_patch_updates_and_names_the_unclassified_one() {
        assert_eq!(
            outcomes(UpdateScope::Patch),
            [
                None,
                Some(SkipReason::OutsideScope),
                Some(SkipReason::OutsideScope),
                Some(SkipReason::UnclassifiedUpdate),
                None,
            ]
        );
    }

    #[test]
    fn minor_and_patch_leaves_major_out() {
        assert_eq!(
            outcomes(UpdateScope::MinorAndPatch),
            [
                None,
                None,
                Some(SkipReason::OutsideScope),
                Some(SkipReason::UnclassifiedUpdate),
                None,
            ]
        );
    }

    #[test]
    fn major_keeps_only_major_updates() {
        assert_eq!(
            outcomes(UpdateScope::Major),
            [
                Some(SkipReason::OutsideScope),
                Some(SkipReason::OutsideScope),
                None,
                Some(SkipReason::UnclassifiedUpdate),
                Some(SkipReason::OutsideScope),
            ]
        );
    }

    #[test]
    fn a_demoted_item_does_not_fail_the_run() {
        let mut items = vec![applied(resolved("1.0.0"), "2.0.0")];
        demote_outside_scope(&mut items, UpdateScope::Patch);
        assert!(!items[0].is_unresolved());
        assert_eq!(items[0].target(), Some(&ConcreteVersion::from("2.0.0")));
    }
}
