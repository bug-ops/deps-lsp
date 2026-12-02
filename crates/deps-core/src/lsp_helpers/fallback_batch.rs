//! The post-reparse half of the cooldown-fallback guard, for any number of edits at once.
//!
//! [`fallback_edit_excludes_newer`](super::fallback_edit_excludes_newer) is the one-candidate
//! case, so the single and the bulk planner share one implementation of the guard. Verifying many
//! candidates against one edited copy keeps planning linear in the manifest size (#2214).
//!
//! ASSUMPTION: a re-parsed occurrence's requirement is read from its own version span only, so
//! another occurrence's edit, same-named or not, does not change it. It holds because
//! `plan_dependency`'s literal-span gate (`NonLiteralSpan`) runs before any substitute is
//! planned, so a candidate reads only its own span, and re-parsed occurrences are located by
//! name and version start. Overlapping edits are never verified together, and a copy that
//! cannot be parsed, or loses an occurrence, is split until each candidate is verified alone.

use std::collections::{BTreeMap, HashMap};

use super::{
    EcosystemFormatter, FallbackEditRejection, FallbackEditVerdict, LineOffsetTable, NormalizeName,
    check_original_requirement, check_reparsed_requirement,
};
use crate::edit::{ManifestEdit, ManifestReparse, apply_edits};
use crate::position::Position;
use crate::{ConcreteVersion, Dependency, NormalizedName};

/// An edit that passed the pre-reparse checks and still needs the post-reparse ones.
pub(crate) struct GuardCandidate<'a> {
    dep: &'a dyn Dependency,
    edit: ManifestEdit,
    fallback: &'a ConcreteVersion,
    strictly_newer: &'a [ConcreteVersion],
}

impl<'a> GuardCandidate<'a> {
    /// Runs the checks that need no reparse.
    pub(crate) fn new(
        formatter: &dyn EcosystemFormatter,
        dep: &'a dyn Dependency,
        edit: ManifestEdit,
        fallback: &'a ConcreteVersion,
        available: &'a [ConcreteVersion],
    ) -> Result<Self, FallbackEditRejection> {
        let strictly_newer =
            check_original_requirement(formatter, dep, &edit, fallback, available)?;
        Ok(Self {
            dep,
            edit,
            fallback,
            strictly_newer,
        })
    }
}

struct Located<'c> {
    candidate: &'c GuardCandidate<'c>,
    name: NormalizedName,
    start: usize,
    end: usize,
}

/// Edits that can share one scratch copy: no two overlap unless identical.
#[derive(Default)]
struct Round<'c> {
    splices: BTreeMap<usize, (usize, &'c str)>,
    members: Vec<usize>,
}

impl<'c> Round<'c> {
    fn accepts(&self, item: &'c Located<'c>) -> bool {
        let new_text = item.candidate.edit.new_text.as_str();
        if self.splices.get(&item.start) == Some(&(item.end, new_text)) {
            return true;
        }
        self.splices
            .range(..item.start)
            .next_back()
            .is_none_or(|(_, &(end, _))| end <= item.start)
            && self
                .splices
                .range(item.start..)
                .next()
                .is_none_or(|(&start, _)| start > item.start && start >= item.end)
    }

    fn push(&mut self, index: usize, item: &'c Located<'c>) {
        self.splices.insert(
            item.start,
            (item.end, item.candidate.edit.new_text.as_str()),
        );
        self.members.push(index);
    }
}

struct Verification<'c> {
    formatter: &'c dyn EcosystemFormatter,
    reparse: &'c dyn ManifestReparse,
    content: &'c str,
    items: &'c [Located<'c>],
}

/// The verdict of every candidate, in order.
///
/// Reparses once per conflict-free group, plus the splits needed to isolate a candidate that
/// spoils its group.
pub(crate) fn verify_candidates<'c>(
    formatter: &'c dyn EcosystemFormatter,
    reparse: &'c dyn ManifestReparse,
    content: &'c str,
    candidates: &'c [GuardCandidate<'c>],
) -> Vec<FallbackEditVerdict> {
    let table = LineOffsetTable::new(content);
    let items: Vec<Located<'_>> = candidates
        .iter()
        .map(|candidate| Located {
            candidate,
            name: formatter.normalize_package_name(candidate.dep.name()),
            start: table.position_to_byte_offset(content, candidate.edit.range.start),
            end: table.position_to_byte_offset(content, candidate.edit.range.end),
        })
        .collect();

    let mut rounds: Vec<Round<'_>> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if let Some(round) = rounds.iter_mut().find(|round| round.accepts(item)) {
            round.push(index, item);
        } else {
            let mut round = Round::default();
            round.push(index, item);
            rounds.push(round);
        }
    }

    let verification = Verification {
        formatter,
        reparse,
        content,
        items: &items,
    };
    let mut verdicts =
        vec![FallbackEditVerdict::Rejected(FallbackEditRejection::ReparseFailed); items.len()];
    for round in &rounds {
        verification.verify(&round.members, &mut verdicts);
    }
    verdicts
}

impl Verification<'_> {
    /// Verifies `members` against one copy carrying all their edits. A failure that another
    /// member's edit could have caused is retried on a smaller set, down to the member alone.
    fn verify(&self, members: &[usize], verdicts: &mut [FallbackEditVerdict]) {
        let items: Vec<(usize, &Located<'_>)> = members
            .iter()
            .filter_map(|&index| Some((index, self.items.get(index)?)))
            .collect();
        let splices: BTreeMap<usize, &Located<'_>> =
            items.iter().map(|&(_, item)| (item.start, item)).collect();
        let edits: Vec<ManifestEdit> = splices
            .values()
            .map(|item| item.candidate.edit.clone())
            .collect();
        let edited = apply_edits(self.content, &edits);
        let Some(parsed) = self.reparse.reparse(&edited) else {
            if let &[alone] = members {
                if let Some(slot) = verdicts.get_mut(alone) {
                    *slot = FallbackEditVerdict::Rejected(FallbackEditRejection::ReparseFailed);
                }
            } else {
                self.split(members, verdicts);
            }
            return;
        };

        // Where each edit starts in the copy: shifted by the length changes before it.
        let table = LineOffsetTable::new(&edited);
        let (mut added, mut removed) = (0, 0);
        let mut shifted: HashMap<usize, Position> = HashMap::with_capacity(splices.len());
        for (nth, (&start, item)) in splices.iter().enumerate() {
            let position = if nth == 0 {
                item.candidate.edit.range.start
            } else {
                table.byte_offset_to_position(&edited, start + added - removed)
            };
            shifted.insert(start, position);
            if let Some(replaced) = item.end.checked_sub(start) {
                added += item.candidate.edit.new_text.len();
                removed += replaced;
            }
        }

        // `None` marks a (name, version start) held by more than one dependency.
        let mut occurrences: HashMap<(NormalizedName, Position), Option<&dyn Dependency>> =
            HashMap::new();
        for dep in parsed.dependencies() {
            let Some(range) = dep.version_range() else {
                continue;
            };
            occurrences
                .entry((
                    self.formatter.normalize_package_name(dep.name()),
                    range.start,
                ))
                .and_modify(|found| *found = None)
                .or_insert(Some(dep));
        }

        let mut unlocated = Vec::new();
        for (index, item) in items {
            let found = shifted
                .get(&item.start)
                .and_then(|&position| occurrences.get(&(item.name.clone(), position)))
                .copied()
                .flatten();
            let verdict = match found {
                Some(edited_dep) => check_reparsed_requirement(
                    self.formatter,
                    edited_dep,
                    item.candidate.fallback,
                    item.candidate.strictly_newer,
                ),
                None => {
                    unlocated.push(index);
                    FallbackEditVerdict::Rejected(FallbackEditRejection::OccurrenceNotUnique)
                }
            };
            if let Some(slot) = verdicts.get_mut(index) {
                *slot = verdict;
            }
        }

        if members.len() > 1 && !unlocated.is_empty() {
            if unlocated.len() == members.len() {
                self.split(members, verdicts);
            } else {
                self.verify(&unlocated, verdicts);
            }
        }
    }

    fn split(&self, members: &[usize], verdicts: &mut [FallbackEditVerdict]) {
        let (head, tail) = members.split_at(members.len() / 2);
        self.verify(head, verdicts);
        self.verify(tail, verdicts);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::lsp_helpers::{
        BoundedVersionReq, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy, OsvNaming,
        PackageNaming, PackageRendering, RequirementMatcher, RequirementResolution, SourcePolicy,
    };
    use crate::position::Range;
    use crate::{PackageName, ParseResult, TypedParseResult, VersionReq};

    struct Dep {
        name: PackageName,
        requirement: VersionReq,
        range: Range,
    }

    crate::impl_unprobed_dependency!(Dep);

    impl Dependency for Dep {
        fn name(&self) -> &PackageName {
            &self.name
        }
        fn name_range(&self) -> Range {
            Range::new(self.range.start, self.range.start)
        }
        fn version_requirement(&self) -> Option<&VersionReq> {
            Some(&self.requirement)
        }
        fn version_range(&self) -> Option<Range> {
            Some(self.range)
        }
        fn source(&self) -> crate::parser::DependencySource {
            crate::parser::DependencySource::Registry
        }
    }

    struct Parsed {
        deps: Vec<Dep>,
        uri: url::Url,
    }

    impl ParseResult for Parsed {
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

    impl TypedParseResult for Parsed {
        type Dep = Dep;
        fn own_dependencies(&self) -> &[Dep] {
            &self.deps
        }
    }

    /// `name=requirement;` entries; `a|b=...` shares one span, `#` comments out the rest of a
    /// line and `!` makes the whole document unparseable.
    fn parse(content: &str) -> Option<Parsed> {
        if content.contains('!') {
            return None;
        }
        let utf16 = |text: &str| u32::try_from(text.encode_utf16().count()).unwrap();
        let mut deps = Vec::new();
        for (row, line) in (0..).zip(content.lines()) {
            let code = line.split('#').next()?;
            let mut column = 0;
            for entry in code.split_inclusive(';') {
                if let Some((names, requirement)) = entry.trim_end_matches(';').split_once('=') {
                    let start = column + utf16(names) + 1;
                    let range = Range::new(
                        Position::new(row, start),
                        Position::new(row, start + utf16(requirement)),
                    );
                    deps.extend(names.split('|').map(|name| Dep {
                        name: PackageName::new(name),
                        requirement: VersionReq::new(requirement),
                        range,
                    }));
                }
                column += utf16(entry);
            }
        }
        Some(Parsed {
            deps,
            uri: crate::test_util::test_uri("/test/manifest"),
        })
    }

    fn boxed(content: &str) -> Option<Box<dyn ParseResult>> {
        Some(Box::new(parse(content)?))
    }

    struct Matcher(semver::VersionReq);

    impl RequirementMatcher for Matcher {
        fn matches(&self, version: &ConcreteVersion) -> Option<bool> {
            Some(
                self.0
                    .matches(&semver::Version::parse(version.as_str()).ok()?),
            )
        }
        fn strict_prerelease_exclusion(&self) -> bool {
            false
        }
    }

    /// Cargo-like: a bare requirement is a caret, so a substitute needs the exact-pin retry.
    struct Formatter;
    impl PackageNaming for Formatter {}
    impl PackageRendering for Formatter {
        fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
            version.to_string()
        }
        fn format_version_exact_pin(&self, version: &ConcreteVersion) -> Option<String> {
            Some(format!("={version}"))
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
    }
    impl RequirementResolution for Formatter {
        fn compile_bounded_requirement(
            &self,
            requirement: BoundedVersionReq<'_>,
        ) -> Option<Box<dyn RequirementMatcher>> {
            let parsed = semver::VersionReq::parse(requirement.get().as_str()).ok()?;
            Some(Box::new(Matcher(parsed)))
        }
    }
    impl DiagnosticMessages for Formatter {}
    impl DiagnosticPolicy for Formatter {}
    impl SourcePolicy for Formatter {}
    impl OsvNaming for Formatter {}
    impl DependencyFormatter for Formatter {
        type Dep = Dep;
    }

    fn available() -> Vec<ConcreteVersion> {
        ["2.0.0", "1.2.0", "1.1.0", "0.9.0"]
            .map(ConcreteVersion::new)
            .to_vec()
    }

    fn candidates<'a>(
        deps: &'a [Dep],
        fallback: &'a ConcreteVersion,
        available: &'a [ConcreteVersion],
        mut text: impl FnMut(usize) -> &'static str,
    ) -> Vec<GuardCandidate<'a>> {
        deps.iter()
            .enumerate()
            .map(|(i, dep)| {
                let edit = ManifestEdit {
                    range: dep.range,
                    new_text: text(i).to_string(),
                };
                GuardCandidate::new(&Formatter, dep, edit, fallback, available).unwrap()
            })
            .collect()
    }

    /// Spans are judged against both neighbours, whatever order the candidates arrive in.
    #[test]
    fn round_accepts_only_disjoint_or_identical_splices() {
        let content = "a=0.9.0;";
        let parsed = parse(content).unwrap();
        let available = available();
        let fallback = ConcreteVersion::new("1.1.0");
        let good = candidates(&parsed.deps, &fallback, &available, |_| "=1.1.0");
        let other = candidates(&parsed.deps, &fallback, &available, |_| "other");
        let located = |candidate, name: &str, start, end| Located {
            candidate,
            name: NormalizedName::for_test(name),
            start,
            end,
        };
        let held = located(&good[0], "held", 10, 15);
        let mut round = Round::default();
        round.push(0, &held);

        for (start, end, accepted) in [
            (0, 5, true),
            (5, 10, true),
            (5, 11, false),
            (12, 14, false),
            (15, 20, true),
            (14, 20, false),
            (10, 12, false),
        ] {
            let probe = located(&good[0], "probe", start, end);
            assert_eq!(round.accepts(&probe), accepted, "{start}..{end}");
        }
        assert!(round.accepts(&located(&good[0], "held", 10, 15)));
        assert!(!round.accepts(&located(&other[0], "probe", 10, 15)));

        let insertion = located(&good[0], "held", 10, 10);
        let mut round = Round::default();
        round.push(0, &insertion);
        assert!(!round.accepts(&located(&other[0], "probe", 10, 10)));
    }

    #[test]
    fn candidates_in_reverse_document_order_share_one_reparse() {
        let content = "é=0.9.0;b=0.9.0;😀=0.9.0;";
        let mut deps = parse(content).unwrap().deps;
        deps.reverse();
        let available = available();
        let fallback = ConcreteVersion::new("1.1.0");
        let candidates = candidates(&deps, &fallback, &available, |_| "=1.1.0");
        let calls = Cell::new(0);
        let counting = |content: &str| {
            calls.set(calls.get() + 1);
            boxed(content)
        };

        let verdicts = verify_candidates(&Formatter, &counting, content, &candidates);

        assert_eq!(verdicts, vec![FallbackEditVerdict::Writable; 3]);
        assert_eq!(calls.get(), 1);
    }

    /// A copy that parses but loses every occurrence of its group is split, and an occurrence
    /// lost even alone is rejected.
    #[test]
    fn a_group_that_loses_every_occurrence_is_split() {
        let content = "a=0.9.0;b=0.9.0;c=0.9.0;d=0.9.0;";
        let parsed = parse(content).unwrap();
        let available = available();
        let fallback = ConcreteVersion::new("1.1.0");
        let candidates = candidates(&parsed.deps, &fallback, &available, |_| "=1.1.0");
        let loses_groups = |content: &str| {
            boxed(if content.matches("=1.1.0").count() > 1 {
                ""
            } else {
                content
            })
        };

        assert_eq!(
            verify_candidates(&Formatter, &loses_groups, content, &candidates),
            vec![FallbackEditVerdict::Writable; 4]
        );
        assert_eq!(
            verify_candidates(&Formatter, &|_: &str| boxed(""), content, &candidates),
            vec![FallbackEditVerdict::Rejected(FallbackEditRejection::OccurrenceNotUnique); 4]
        );
    }

    /// Every assignment of good, rejected and document-breaking edits gets the same verdicts
    /// together as one by one, across several edits per line, non-ASCII names, a shared span
    /// and a repeated name.
    #[test]
    fn verdicts_together_equal_verdicts_alone() {
        const TEXTS: [&str; 5] = ["=1.1.0", "1.1.0", "=1.2.0", "!", "#"];
        let layouts = [
            "a=0.9.0;é=0.9.0;😀=0.9.0;d=0.9.0;e=0.9.0;",
            "é=0.9.0;b=0.9.0;\r\nc|d=0.9.0;😀=0.9.0;a=0.9.0;",
            "a=0.9.0;a=0.9.0;\nb=0.9.0;a=0.9.0;c=0.9.0;",
        ];
        let available = available();
        let fallback = ConcreteVersion::new("1.1.0");
        for content in layouts {
            let parsed = parse(content).unwrap();
            for mut combination in 0..TEXTS.len().pow(5) {
                let candidates = candidates(&parsed.deps[..5], &fallback, &available, |_| {
                    let text = TEXTS[combination % TEXTS.len()];
                    combination /= TEXTS.len();
                    text
                });

                let together = verify_candidates(&Formatter, &boxed, content, &candidates);
                let alone: Vec<_> = candidates
                    .iter()
                    .flat_map(|candidate| {
                        let one = std::slice::from_ref(candidate);
                        verify_candidates(&Formatter, &boxed, content, one)
                    })
                    .collect();

                let texts: Vec<_> = candidates.iter().map(|c| &c.edit.new_text).collect();
                assert_eq!(together, alone, "{content:?} {texts:?}");
            }
        }
    }

    #[test]
    fn one_unparseable_edit_costs_a_logarithmic_number_of_reparses() {
        let content = (0..64)
            .map(|i| format!("p{i}=0.9.0;\n"))
            .collect::<Vec<_>>()
            .concat();
        let parsed = parse(&content).unwrap();
        let available = available();
        let fallback = ConcreteVersion::new("1.1.0");
        let candidates = candidates(&parsed.deps, &fallback, &available, |i| {
            if i == 20 { "!" } else { "=1.1.0" }
        });
        let calls = Cell::new(0);
        let counting = |content: &str| {
            calls.set(calls.get() + 1);
            boxed(content)
        };

        let verdicts = verify_candidates(&Formatter, &counting, &content, &candidates);

        let written = verdicts
            .iter()
            .filter(|verdict| **verdict == FallbackEditVerdict::Writable)
            .count();
        assert_eq!(written, 63);
        assert_eq!(calls.get(), 13);
    }

    /// #2232: repeating one name does not add reparses.
    #[test]
    fn repeated_names_share_one_reparse() {
        let content = (0..100)
            .map(|_| "a=0.9.0;b=0.9.0;c=0.9.0;d=0.9.0;e=0.9.0;\n")
            .collect::<String>();
        let parsed = parse(&content).unwrap();
        let available = available();
        let fallback = ConcreteVersion::new("1.1.0");
        let candidates = candidates(&parsed.deps, &fallback, &available, |_| "=1.1.0");
        let calls = Cell::new(0);
        let counting = |content: &str| {
            calls.set(calls.get() + 1);
            boxed(content)
        };

        let verdicts = verify_candidates(&Formatter, &counting, &content, &candidates);

        assert_eq!(verdicts, vec![FallbackEditVerdict::Writable; 500]);
        assert_eq!(calls.get(), 1);
    }

    /// #2214: the bulk planner reparses twice (substitutes, then exact-pin retries) however
    /// many dependencies are held, and writes what the per-dependency guard writes.
    #[cfg(feature = "lsp-responses")]
    #[test]
    fn bulk_planning_reparses_twice_however_many_dependencies_are_held() {
        use crate::edit::{collect_bulk_updates, writable_fallback_edit};
        use crate::lsp_helpers::{BoundDependency, CooldownFallback, PackageVersions, VersionData};

        let content = (0..40)
            .map(|i| format!("p{i}é=0.9.0;q{i}=0.9.0;\n"))
            .collect::<Vec<_>>()
            .concat();
        let parsed = parse(&content).unwrap();
        let recent =
            crate::PublishTime::from_unix_secs(crate::PublishTime::now().as_unix_secs() - 60);
        let available = available();
        let package = PackageVersions::new("2.0.0".into(), std::sync::Arc::from(available.clone()))
            .with_published_at(recent)
            .with_cooldown_fallback(CooldownFallback::new(
                "1.1.0".into(),
                crate::PublishTime::from_unix_secs(1_000),
            ));
        let cached: std::collections::HashMap<_, _> = parsed
            .deps
            .iter()
            .map(|dep| (Formatter.normalize_package_name(&dep.name), package.clone()))
            .collect();
        let resolved = std::collections::HashMap::new();
        let calls = Cell::new(0);
        let counting = |content: &str| {
            calls.set(calls.get() + 1);
            boxed(content)
        };

        let planned = collect_bulk_updates(
            &parsed,
            &content,
            VersionData::new(&cached, &resolved),
            crate::FreshnessSettings::Enabled {
                cooldown: crate::CooldownWindow::DEFAULT,
            },
            &Formatter,
            &counting,
            crate::edit::UpdateScope::All,
        );

        assert_eq!(calls.get(), 2);
        let alone: Vec<ManifestEdit> = parsed
            .deps
            .iter()
            .filter_map(|dep| {
                writable_fallback_edit(
                    &boxed,
                    &content,
                    &BoundDependency::new(&Formatter, dep),
                    &ManifestEdit {
                        range: dep.range,
                        new_text: "1.1.0".to_string(),
                    },
                    &"1.1.0".into(),
                    &available,
                    &crate::PackageKey::new(&dep.name, &Formatter),
                )
            })
            .collect();
        assert_eq!(alone.len(), 80);
        assert!(alone.iter().all(|edit| edit.new_text == "=1.1.0"));
        let planned: Vec<_> = planned.into_iter().map(|update| update.edit).collect();
        assert_eq!(planned, alone);
    }
}
