use tower_lsp_server::ls_types::{CodeLens, Command, Position, Range, TextEdit};

use crate::TypedParseResult;

use super::{DependencyFormatter, VersionData};

/// `workspace/executeCommand` id for the bulk "Pin N {noun} to commit SHA" code lens.
///
/// Issue #633, generalized cross-ecosystem in #640 — shared by every ecosystem that
/// overrides [`crate::ParsedManifest::collect_pin_all_to_sha_edits`], mirroring
/// `deps-lsp.updateAllOutdated`'s single-command-for-every-ecosystem shape.
pub const PIN_ALL_TO_SHA_COMMAND_ID: &str = "deps-lsp.pinAllToSha";

/// Singular/plural noun for an ecosystem's bulk "Pin N {noun} to commit SHA" lens title,
/// consulted by [`build_pin_all_to_sha_lens`] — see
/// [`crate::EcosystemBase::pin_all_to_sha_noun`].
// Exhaustive: closed singular/plural pair — every ecosystem implementing
// `pin_all_to_sha_noun` constructs this by literal, and a third field would need a new
// concept entirely, not an extension of this one (issue #769).
#[derive(Debug, Clone, Copy)]
pub struct PinNoun {
    /// Singular form, e.g. `"action"`.
    pub singular: &'static str,
    /// Plural form, e.g. `"actions"`.
    pub plural: &'static str,
}

/// Manifest edits bringing every safely-editable outdated dependency to `latest`.
///
/// Any non-planned `latest` under a hold with an eligible version is replaced by that version.
///
/// `reparse` re-reads an edited scratch copy so a substitute edit is written only when it is
/// proven to exclude every newer version. Plans exactly as `deps-cli update` does, so the lens,
/// its command and the CLI write the same edits (CLI-only `--package`/`[update].ignore` filters
/// and LSP suppression aside).
///
/// Classifies every dependency via [`crate::edit::collect_update_candidates`] and keeps only its
/// [`UpdateCandidate::Planned`](crate::edit::UpdateCandidate::Planned) subset (deduped). A
/// dependency is included when all of the following hold:
/// - it declares a `version_range` (a span to rewrite exists);
/// - a `latest` version is known in `versions.cached` (normalized name first, then raw —
///   mirroring [`crate::lsp_helpers::generate_diagnostics_from_cache`]);
/// - it declares a non-empty version requirement that [`crate::edit::requirement_is_placeholder_for`]
///   does not consider an unexpanded placeholder (#1370 central gate);
/// - the formatter's
///   [`requirement_status_for`](crate::lsp_helpers::DependencyGate::requirement_status_for)
///   reports the declared requirement as [`Outdated`](crate::lsp_helpers::RequirementStatus::Outdated)
///   — the same predicate the diagnostics pipeline's outdated rule calls, though that rule
///   also gates on `formatter.can_resolve_source`, which this planner does not check, so the
///   two counts can diverge for a dependency whose source this ecosystem cannot resolve;
///
/// An `Outdated` dependency is then dropped as
/// [`Unplannable`](crate::edit::UpdateCandidate::Unplannable) — neither counted nor edited —
/// when any of these hold:
/// - the cached `latest` fails the `is_safe_version_string` gate
///   ([`UnplannableReason::UnsafeLatestVersion`](crate::edit::UnplannableReason::UnsafeLatestVersion));
/// - the **literal-span guard** (`literal_span_matches`) fails: `content` sliced over
///   `version_range` must still be (up to whitespace and NuGet's bracket wrap) the literal
///   text — [`Dependency::version_literal`](crate::Dependency::version_literal) when the
///   ecosystem provides one (e.g. `deps-swift`, whose synthesized comparator requirement
///   string diverges from the bare literal `version_range` spans), falling back to the
///   declared requirement text otherwise. Some ecosystems point `version_range` at something
///   that is not a version literal at all — a Maven `${property}` reference or a Gradle DSL
///   variable/version-catalog alias (or GitHub Actions' TagIndex SHA ground truth, or
///   GitLab CI's PinStyle overrides) — and rewriting those spans would corrupt the manifest
///   instead of fixing it
///   ([`UnplannableReason::NonLiteralSpan`](crate::edit::UnplannableReason::NonLiteralSpan));
/// - the formatter's rewrite would be a no-op
///   ([`UnplannableReason::NoOpRewrite`](crate::edit::UnplannableReason::NoOpRewrite)).
///
/// A dependency that is reported but never written
/// ([`UpdateCandidate::ReportOnly`](crate::edit::UpdateCandidate::ReportOnly): one of several
/// constraints of one package, or a peer requirement) is likewise neither counted nor edited.
///
/// Only updates within `scope` are returned ([`crate::edit::UpdateScope`]); an update whose size
/// cannot be determined is left out of every scope except [`UpdateScope::All`](crate::edit::UpdateScope::All).
///
/// Accepted edits are sorted by start position; a later edit whose start falls before the
/// previous edit's end (an overlap — a `WorkspaceEdit` protocol violation) is dropped with
/// a `tracing::warn!`. No current parser produces overlapping `version_range`s, so this is
/// a guard against future parser changes, not an expected code path.
///
/// `content` is the manifest source, needed for the literal-span guard above — the same
/// parameter [`ParsedManifest::generate_completions`](crate::ParsedManifest::generate_completions)
/// already threads through for a similar reason.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{
///     collect_update_all_edits, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
///     OsvNaming, PackageNaming, PackageRendering, PackageVersions, RequirementResolution,
///     SourcePolicy, VersionData,
/// };
/// use deps_core::{
/// ConcreteVersion, Dependency, NormalizedName, PackageName, ParseResult, TypedParseResult,
/// VersionReq,
/// };
/// use std::any::Any;
/// use std::collections::HashMap;
/// use tower_lsp_server::ls_types::{Position, Range};
///
/// struct MockFormatter;
/// impl PackageNaming for MockFormatter {}
/// impl PackageRendering for MockFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         format!("https://example.com/{}", name.as_str())
///     }
/// }
/// impl RequirementResolution for MockFormatter {}
/// impl DiagnosticMessages for MockFormatter {}
/// impl DiagnosticPolicy for MockFormatter {}
/// impl SourcePolicy for MockFormatter {}
/// impl OsvNaming for MockFormatter {}
/// impl DependencyFormatter for MockFormatter {
///     type Dep = MockDep;
/// }
///
/// struct MockDep {
///     name: PackageName,
///     version_req: VersionReq,
///     version_range: deps_core::position::Range,
///     name_range: deps_core::position::Range,
/// }
/// # deps_core::impl_unprobed_dependency!(MockDep);
/// impl Dependency for MockDep {
///     fn name(&self) -> &PackageName { &self.name }
///     fn name_range(&self) -> deps_core::position::Range { self.name_range }
///     fn version_requirement(&self) -> Option<&VersionReq> { Some(&self.version_req) }
///     fn version_range(&self) -> Option<deps_core::position::Range> { Some(self.version_range) }
///     fn source(&self) -> deps_core::parser::DependencySource {
///         deps_core::parser::DependencySource::Registry
///     }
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
/// let parse_result = MockParseResult {
///     deps: vec![MockDep {
///         name: PackageName::new("serde"),
///         version_req: VersionReq::new("1.0.0"),
///         version_range: Range::new(Position::new(0, 9), Position::new(0, 14)).into(),
///         name_range: Range::new(Position::new(0, 0), Position::new(0, 5)).into(),
///     }],
///     uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
/// };
///
/// let mut cached = HashMap::new();
/// cached.insert(NormalizedName::for_test("serde"), PackageVersions::latest_only("1.2.0"));
/// let resolved = HashMap::new();
///
/// let edits = collect_update_all_edits(
///     &parse_result,
///     content,
///     VersionData::new(&cached, &resolved),
///     deps_core::FreshnessSettings::Disabled,
///     &MockFormatter,
///     &|_: &str| None,
///     deps_core::edit::UpdateScope::All,
/// );
///
/// assert_eq!(edits.len(), 1);
/// assert_eq!(edits[0].new_text, "1.2.0");
/// ```
pub fn collect_update_all_edits<P, F>(
    parse_result: &P,
    content: &str,
    versions: VersionData<'_>,
    freshness: crate::freshness::FreshnessSettings,
    formatter: &F,
    reparse: &dyn crate::edit::ManifestReparse,
    scope: crate::edit::UpdateScope,
) -> Vec<TextEdit>
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    planned_update_all(
        parse_result,
        content,
        versions,
        freshness,
        formatter,
        reparse,
        scope,
    )
    .into_iter()
    .map(|planned| planned.edit.into())
    .collect()
}

/// One planning pass whose [`ScopeCounter`](crate::edit::ScopeCounter) gives, for every scope,
/// the number of edits [`collect_update_all_edits`] would return for it.
pub(crate) fn count_update_all_scopes<P, F>(
    parse_result: &P,
    content: &str,
    versions: VersionData<'_>,
    freshness: crate::freshness::FreshnessSettings,
    formatter: &F,
    reparse: &dyn crate::edit::ManifestReparse,
) -> crate::edit::ScopeCounter
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    let suppression = versions
        .suppression
        .map_or_default(|set| set.resolve(formatter));
    let edits = crate::edit::plan_bulk_updates(
        parse_result,
        content,
        versions,
        freshness,
        formatter,
        reparse,
    )
    .into_iter()
    .map(|planned| crate::edit::CountedEdit {
        kind: planned.update_kind(),
        hidden: suppression
            .for_package(planned.key.normalized())
            .hides_outdated(),
        edit: planned.edit,
    })
    .collect();
    crate::edit::ScopeCounter::new(edits)
}

fn planned_update_all<P, F>(
    parse_result: &P,
    content: &str,
    versions: VersionData<'_>,
    freshness: crate::freshness::FreshnessSettings,
    formatter: &F,
    reparse: &dyn crate::edit::ManifestReparse,
    scope: crate::edit::UpdateScope,
) -> Vec<crate::edit::PlannedUpdate>
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    let suppression = versions
        .suppression
        .map_or_default(|set| set.resolve(formatter));
    crate::edit::collect_bulk_updates(
        parse_result,
        content,
        versions,
        freshness,
        formatter,
        reparse,
        scope,
    )
    .into_iter()
    .filter(|planned| {
        !suppression
            .for_package(planned.key.normalized())
            .hides_outdated()
    })
    .collect()
}

impl From<crate::edit::ManifestEdit> for TextEdit {
    fn from(edit: crate::edit::ManifestEdit) -> Self {
        Self {
            range: edit.range.into(),
            new_text: edit.new_text,
        }
    }
}

impl crate::edit::EditSpan for TextEdit {
    fn start(&self) -> (u32, u32) {
        (self.range.start.line, self.range.start.character)
    }

    fn end(&self) -> (u32, u32) {
        (self.range.end.line, self.range.end.character)
    }
}

/// Zero or one "Update N outdated" lens for the document, bound to `command_id`.
///
/// The caller takes `count` from the very edits its command applies
/// ([`collect_update_all_edits`]), so the title and the edits cannot disagree. Returns no lens
/// when `count` is zero: a permanent line-0 annotation on every up-to-date manifest would be
/// noise.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::update_all_lens;
///
/// let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
/// assert!(update_all_lens(0, &uri, "deps-lsp.updateAllOutdated").is_none());
///
/// let lens = update_all_lens(1, &uri, "deps-lsp.updateAllOutdated").unwrap();
/// assert_eq!(lens.command.unwrap().title, "Update 1 outdated dependency");
/// ```
#[must_use]
pub fn update_all_lens(count: usize, uri: &url::Url, command_id: &str) -> Option<CodeLens> {
    update_scope_lens(crate::edit::UpdateScope::All, count, uri, command_id)
}

/// Zero or one "Update N outdated" lens limited to `scope`, bound to `command_id`.
///
/// The title names the scope unless it is [`UpdateScope::All`](crate::edit::UpdateScope::All),
/// whose lens is exactly [`update_all_lens`]. The command receives `scope` as an argument next
/// to the URI so it plans the same edits the `count` was taken from; the `All` lens carries no
/// scope argument.
///
/// # Examples
///
/// ```
/// use deps_core::edit::UpdateScope;
/// use deps_core::lsp_helpers::update_scope_lens;
///
/// let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
/// assert!(update_scope_lens(UpdateScope::Patch, 0, &uri, "cmd").is_none());
///
/// let lens = update_scope_lens(UpdateScope::Patch, 2, &uri, "cmd").unwrap();
/// assert_eq!(
///     lens.command.unwrap().title,
///     "Update 2 outdated dependencies (patch only)"
/// );
/// ```
#[must_use]
pub fn update_scope_lens(
    scope: crate::edit::UpdateScope,
    count: usize,
    uri: &url::Url,
    command_id: &str,
) -> Option<CodeLens> {
    let noun = match count {
        0 => return None,
        1 => "Update 1 outdated dependency".to_string(),
        _ => format!("Update {count} outdated dependencies"),
    };
    let (title, argument) = match scope_qualifier(scope) {
        None => (noun, serde_json::json!({ "uri": uri.as_str() })),
        Some(qualifier) => (
            format!("{noun} ({qualifier})"),
            serde_json::json!({ "uri": uri.as_str(), "scope": scope }),
        ),
    };

    Some(CodeLens {
        range: Range::new(Position::new(0, 0), Position::new(0, 0)),
        command: Some(Command {
            title,
            command: command_id.to_string(),
            arguments: Some(vec![argument]),
        }),
        data: None,
    })
}

/// What a lens title says about `scope`, `None` for the unrestricted one.
const fn scope_qualifier(scope: crate::edit::UpdateScope) -> Option<&'static str> {
    use crate::edit::UpdateScope;

    match scope {
        UpdateScope::All => None,
        UpdateScope::Patch => Some("patch only"),
        UpdateScope::MinorAndPatch => Some("minor and patch"),
        UpdateScope::Major => Some("major only"),
    }
}

/// Zero or one lens for the bulk "Pin N {noun} to commit SHA" command, from an
/// already-computed edit `count`.
///
/// Issue #633, generalized cross-ecosystem in #640 — the caller (`deps-lsp`'s
/// `handlers::code_lens`) takes `count = ecosystem.collect_pin_all_to_sha_edits(..).len()`
/// itself, so the lens title and the edits the `deps-lsp.pinAllToSha` command applies can
/// never disagree about how many there are. Returns no lens when `count` is zero — a
/// permanent line-0 annotation on a manifest with nothing to pin would be noise.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{PinNoun, build_pin_all_to_sha_lens};
///
/// let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
/// let noun = PinNoun { singular: "action", plural: "actions" };
///
/// assert!(build_pin_all_to_sha_lens(0, noun, &uri).is_none());
///
/// let lens = build_pin_all_to_sha_lens(1, noun, &uri).unwrap();
/// let command = lens.command.unwrap();
/// assert_eq!(command.title, "Pin 1 action to commit SHA");
/// assert_eq!(command.command, deps_core::lsp_helpers::PIN_ALL_TO_SHA_COMMAND_ID);
///
/// let lens = build_pin_all_to_sha_lens(3, noun, &uri).unwrap();
/// assert_eq!(lens.command.unwrap().title, "Pin 3 actions to commit SHA");
/// ```
#[must_use]
pub fn build_pin_all_to_sha_lens(count: usize, noun: PinNoun, uri: &url::Url) -> Option<CodeLens> {
    if count == 0 {
        return None;
    }

    let title = if count == 1 {
        format!("Pin 1 {} to commit SHA", noun.singular)
    } else {
        format!("Pin {count} {} to commit SHA", noun.plural)
    };

    Some(CodeLens {
        range: Range::new(Position::new(0, 0), Position::new(0, 0)),
        command: Some(Command {
            title,
            command: PIN_ALL_TO_SHA_COMMAND_ID.to_string(),
            arguments: Some(vec![serde_json::json!({ "uri": uri.as_str() })]),
        }),
        data: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lsp_helpers::test_support::*;
    use crate::lsp_helpers::*;
    use crate::{ConcreteVersion, Dependency, PackageName, ParseResult, VersionReq};
    use std::collections::HashMap;

    mod update_all_edits_tests {
        use super::*;
        use tower_lsp_server::ls_types::{Position, Range};

        struct UaeDep {
            name: PackageName,
            version_req: Option<VersionReq>,
            version_range: Option<Range>,
            kind: Option<crate::DependencyKind>,
        }

        crate::impl_unprobed_dependency!(UaeDep);
        impl Dependency for UaeDep {
            fn name(&self) -> &PackageName {
                &self.name
            }
            fn kind(&self) -> Option<crate::DependencyKind> {
                self.kind
            }
            fn name_range(&self) -> crate::position::Range {
                Range::default().into()
            }
            fn version_requirement(&self) -> Option<&VersionReq> {
                self.version_req.as_ref()
            }
            fn version_range(&self) -> Option<crate::position::Range> {
                self.version_range.map(Into::into)
            }
            fn source(&self) -> crate::parser::DependencySource {
                crate::parser::DependencySource::Registry
            }
        }

        struct UaeParseResult {
            deps: Vec<UaeDep>,
            uri: url::Url,
        }

        impl ParseResult for UaeParseResult {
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

        impl crate::TypedParseResult for UaeParseResult {
            type Dep = UaeDep;
            fn own_dependencies(&self) -> &[UaeDep] {
                &self.deps
            }
        }

        fn range(sl: u32, sc: u32, el: u32, ec: u32) -> Range {
            Range::new(Position::new(sl, sc), Position::new(el, ec))
        }

        fn dep(name: &str, req: Option<&str>, vr: Option<Range>) -> UaeDep {
            UaeDep {
                name: PackageName::new(name),
                version_req: req.map(VersionReq::new),
                version_range: vr,
                kind: None,
            }
        }

        fn peer_dep(name: &str, req: &str, vr: Range) -> UaeDep {
            UaeDep {
                kind: Some(crate::DependencyKind::Peer),
                ..dep(name, Some(req), Some(vr))
            }
        }

        fn bulk_edits(
            pr: &UaeParseResult,
            content: &str,
            cached: &HashMap<NormalizedName, PackageVersions>,
            scope: crate::edit::UpdateScope,
        ) -> Vec<TextEdit> {
            let resolved = HashMap::new();
            collect_update_all_edits(
                pr,
                content,
                VersionData::new(cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                scope,
            )
        }

        #[test]
        fn a_peer_requirement_is_never_a_bulk_edit() {
            let content = "vite = \"^3.0.0\"\nvite = \"^4.0.0\"\n";
            let pr = parse_result(vec![
                peer_dep("vite", "^3.0.0", range(0, 8, 0, 14)),
                dep("vite", Some("^4.0.0"), Some(range(1, 8, 1, 14))),
            ]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("vite"),
                PackageVersions::latest_only("8.4.1"),
            );
            let edits = bulk_edits(&pr, content, &cached, crate::edit::UpdateScope::All);
            assert_eq!(edits.len(), 1, "{edits:?}");
            assert_eq!(edits[0].range, range(1, 8, 1, 14));
        }

        #[test]
        fn a_peer_requirement_is_reported_not_planned() {
            use crate::edit::{ReportOnlyReason, UpdateCandidate, collect_update_candidates};

            let content = "vite = \"^3.0.0\"\n";
            let pr = parse_result(vec![peer_dep("vite", "^3.0.0", range(0, 8, 0, 14))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("vite"),
                PackageVersions::latest_only("8.4.1"),
            );
            let resolved = HashMap::new();
            let candidates = collect_update_candidates(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
            );
            let [UpdateCandidate::ReportOnly { reason, target, .. }] = candidates.as_slice() else {
                panic!("expected one report-only candidate, got {candidates:?}");
            };
            assert_eq!(*reason, ReportOnlyReason::PeerRange);
            assert_eq!(target.as_str(), "8.4.1");
        }

        /// #2375: a never-written row names the same eligible version the diagnostic does.
        #[test]
        fn a_held_latest_reports_the_eligible_version_on_a_report_only_row() {
            use crate::edit::{UpdateCandidate, collect_update_candidates};

            let content = "vite = \"^3.0.0\"\n";
            let pr = parse_result(vec![peer_dep("vite", "^3.0.0", range(0, 8, 0, 14))]);
            let versions = PackageVersions::new(
                "8.4.1".into(),
                std::sync::Arc::from(vec!["8.4.1".into(), "8.4.0".into(), "3.0.0".into()]),
            )
            .with_published_at(crate::PublishTime::now())
            .with_cooldown_fallback(crate::lsp_helpers::CooldownFallback::new(
                "8.4.0".into(),
                crate::PublishTime::from_unix_secs(1_000),
            ));
            let cached = HashMap::from([(NormalizedName::for_test("vite"), versions)]);
            let resolved = HashMap::from([(NormalizedName::for_test("vite"), "3.0.0".into())]);
            let candidates = collect_update_candidates(
                &pr,
                content,
                VersionData::new(&cached, &resolved).with_ecosystem(crate::EcosystemId::Cargo),
                crate::FreshnessSettings::default(),
                &MOCK_FORMATTER.for_dependency(),
            );
            let [UpdateCandidate::ReportOnly { target, .. }] = candidates.as_slice() else {
                panic!("expected one report-only candidate, got {candidates:?}");
            };
            assert_eq!(target.as_str(), "8.4.0");
        }

        #[test]
        fn a_scoped_edit_set_is_a_subset_of_the_unscoped_one() {
            use crate::edit::UpdateScope;

            let content = "a = \"1.0.0\"\nb = \"1.0.0\"\n";
            let pr = parse_result(vec![
                dep("a", Some("1.0.0"), Some(range(0, 5, 0, 10))),
                dep("b", Some("1.0.0"), Some(range(1, 5, 1, 10))),
            ]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("a"),
                PackageVersions::latest_only("1.0.7"),
            );
            cached.insert(
                NormalizedName::for_test("b"),
                PackageVersions::latest_only("2.0.0"),
            );
            let counts: Vec<_> = [
                UpdateScope::All,
                UpdateScope::Patch,
                UpdateScope::MinorAndPatch,
                UpdateScope::Major,
            ]
            .map(|scope| bulk_edits(&pr, content, &cached, scope).len())
            .into();
            // Without a lock file the in-use version is unknown for a range requirement, so
            // neither update can be classified: only `All` writes them.
            assert_eq!(counts, [2, 0, 0, 0]);
        }

        fn parse_result(deps: Vec<UaeDep>) -> UaeParseResult {
            UaeParseResult {
                deps,
                uri: crate::test_util::test_uri("/test/Cargo.toml"),
            }
        }

        /// A formatter whose `is_bounded_requirement_up_to_date` ignores range semantics and
        /// always reports "not up to date" — mirrors NuGet's bare-requirement-is-a-floor
        /// override (`crates/deps-nuget/src/formatter.rs`), used to prove the override
        /// point is actually consulted rather than the trait default. Appends `-forced`
        /// in `format_version_for_text_edit` so the resulting edit is never a no-op: the
        /// override-is-honored test below intentionally declares a requirement already
        /// textually identical to `latest` (to isolate "was the hook consulted" from "is
        /// this genuinely outdated"), which would otherwise be indistinguishable from a
        /// real no-op and get filtered by `collect_update_all_edits`'s no-op guard.
        struct FloorFormatter;

        impl PackageNaming for FloorFormatter {}

        impl PackageRendering for FloorFormatter {
            fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                format!("{version}-forced")
            }

            fn package_url(&self, name: &PackageName) -> String {
                format!("https://example.com/{}", name.as_str())
            }
        }

        impl RequirementResolution for FloorFormatter {
            fn is_bounded_requirement_up_to_date(
                &self,
                _requirement: BoundedVersionReq<'_>,
                _latest: &ConcreteVersion,
            ) -> bool {
                false
            }
        }

        impl DiagnosticMessages for FloorFormatter {}

        impl DiagnosticPolicy for FloorFormatter {}

        impl SourcePolicy for FloorFormatter {}

        impl OsvNaming for FloorFormatter {}

        impl DependencyFormatter for FloorFormatter {
            type Dep = UaeDep;
        }

        #[test]
        fn test_zero_outdated_returns_empty_edits_and_no_lens() {
            let content = r#"serde = "1.0.0""#;
            let pr = parse_result(vec![dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let edits = collect_update_all_edits(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(edits.is_empty());

            let lens = update_all_lens(edits.len(), pr.uri(), "deps-lsp.updateAllOutdated");
            assert!(lens.is_none());
        }

        /// #2331: the lens counts of all four scopes cost one planning pass; planning each scope
        /// with `collect_update_all_edits` (the old shape) costs one pass per scope.
        #[test]
        fn test_scope_counts_cost_a_single_planning_pass() {
            use crate::edit::{BULK_PLAN_PASSES, UpdateScope};

            let content = "serde = \"1.0.0\"\n";
            let pr = parse_result(vec![dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0"),
            );
            let resolved = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);
            let formatter = MOCK_FORMATTER.for_dependency();
            let scopes = [
                UpdateScope::All,
                UpdateScope::Patch,
                UpdateScope::MinorAndPatch,
                UpdateScope::Major,
            ];

            BULK_PLAN_PASSES.with(|passes| passes.set(0));
            let counter = count_update_all_scopes(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &formatter,
                &|_: &str| None,
            );
            for scope in scopes {
                let _ = counter.count(scope);
            }
            assert_eq!(BULK_PLAN_PASSES.with(std::cell::Cell::get), 1);

            BULK_PLAN_PASSES.with(|passes| passes.set(0));
            for scope in scopes {
                let _ = collect_update_all_edits(
                    &pr,
                    content,
                    versions,
                    crate::FreshnessSettings::Disabled,
                    &formatter,
                    &|_: &str| None,
                    scope,
                );
            }
            assert_eq!(BULK_PLAN_PASSES.with(std::cell::Cell::get), 4);
        }

        /// #2331: counting every scope from the one `All` plan agrees with planning per scope.
        #[test]
        fn test_update_all_kinds_partition_matches_per_scope_edits() {
            use crate::edit::UpdateScope;

            let content = "serde = \"1.0.0\"\ntokio = \"1.0.0\"\nrand = \"1.0.0\"\n";
            let pr = parse_result(vec![
                dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14))),
                dep("tokio", Some("1.0.0"), Some(range(1, 9, 1, 14))),
                dep("rand", Some("1.0.0"), Some(range(2, 9, 2, 14))),
            ]);
            let mut cached = HashMap::new();
            let mut resolved = HashMap::new();
            for (name, latest) in [("serde", "1.2.0"), ("tokio", "2.0.0"), ("rand", "1.0.1")] {
                cached.insert(
                    NormalizedName::for_test(name),
                    PackageVersions::latest_only(latest),
                );
                resolved.insert(
                    NormalizedName::for_test(name),
                    ConcreteVersion::new("1.0.0"),
                );
            }
            let versions =
                VersionData::new(&cached, &resolved).with_ecosystem(crate::EcosystemId::Cargo);
            let formatter = MOCK_FORMATTER.for_dependency();
            let reparse = |_: &str| None;

            let counter = count_update_all_scopes(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &formatter,
                &reparse,
            );
            for scope in [
                UpdateScope::All,
                UpdateScope::Patch,
                UpdateScope::MinorAndPatch,
                UpdateScope::Major,
            ] {
                let planned = collect_update_all_edits(
                    &pr,
                    content,
                    versions,
                    crate::FreshnessSettings::Disabled,
                    &formatter,
                    &reparse,
                    scope,
                )
                .len();
                assert_eq!(counter.count(scope), planned, "{scope:?}");
            }
            assert!(counter.count(UpdateScope::All) >= 2);
        }

        #[test]
        fn test_n_outdated_produces_n_edits_with_expected_range_and_text() {
            let content = "serde = \"1.0.0\"\ntokio = \"1.0.0\"\n";
            let pr = parse_result(vec![
                dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14))),
                dep("tokio", Some("1.0.0"), Some(range(1, 9, 1, 14))),
            ]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0"),
            );
            cached.insert(
                NormalizedName::for_test("tokio"),
                PackageVersions::latest_only("1.3.0"),
            );
            let resolved = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let edits = collect_update_all_edits(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert_eq!(edits.len(), 2);
            assert_eq!(edits[0].range, range(0, 9, 0, 14));
            assert_eq!(
                edits[0].new_text,
                MOCK_FORMATTER.format_version_for_text_edit(&ConcreteVersion::new("1.2.0"))
            );
            assert_eq!(edits[1].range, range(1, 9, 1, 14));
            assert_eq!(
                edits[1].new_text,
                MOCK_FORMATTER.format_version_for_text_edit(&ConcreteVersion::new("1.3.0"))
            );

            let lens = update_all_lens(edits.len(), pr.uri(), "deps-lsp.updateAllOutdated")
                .expect("a lens for two edits");
            let command = lens.command.as_ref().expect("lens has a command");
            assert_eq!(command.title, "Update 2 outdated dependencies");
            assert_eq!(command.command, "deps-lsp.updateAllOutdated");
        }

        #[test]
        fn test_singular_title_for_one_outdated_dependency() {
            let content = r#"serde = "1.0.0""#;
            let pr = parse_result(vec![dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0"),
            );
            let resolved = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let edits = collect_update_all_edits(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            let lens = update_all_lens(edits.len(), pr.uri(), "deps-lsp.updateAllOutdated")
                .expect("a lens for one edit");
            assert_eq!(
                lens.command.as_ref().unwrap().title,
                "Update 1 outdated dependency"
            );
        }

        #[test]
        fn test_missing_version_range_is_skipped() {
            let content = "serde = \"1.0.0\"\n";
            let pr = parse_result(vec![dep("serde", Some("1.0.0"), None)]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(edits.is_empty());
        }

        #[test]
        fn test_empty_version_requirement_is_skipped() {
            // Defense-in-depth (H2): an empty requirement would trivially satisfy
            // `literal_span_matches` and get its span overwritten outright, so it must
            // never reach that guard.
            let content = "pkg = \"\"\n";
            let pr = parse_result(vec![dep("pkg", Some(""), Some(range(0, 6, 0, 6)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("pkg"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(
                edits.is_empty(),
                "an empty version requirement must never produce an edit"
            );
        }

        #[test]
        fn test_dependency_absent_from_cache_is_skipped() {
            let content = "git-dep = \"1.0.0\"\n";
            let pr = parse_result(vec![dep(
                "git-dep",
                Some("1.0.0"),
                Some(range(0, 11, 0, 16)),
            )]);
            let cached = HashMap::new();
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(edits.is_empty());
        }

        #[test]
        fn test_empty_cached_latest_is_skipped() {
            // Regression for #303: an empty cached `latest` must never produce an edit — the
            // old no-op guard doesn't catch it (`"" != "1.0.0"`), erasing the requirement.
            let content = "serde = \"1.0.0\"\n";
            let pr = parse_result(vec![dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only(""),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(
                edits.is_empty(),
                "an empty cached latest must never produce a requirement-erasing edit"
            );
        }

        #[test]
        fn test_whitespace_only_cached_latest_is_skipped() {
            let content = "serde = \"1.0.0\"\n";
            let pr = parse_result(vec![dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("   "),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(edits.is_empty());
        }

        #[test]
        fn test_cached_latest_with_unsafe_characters_is_skipped() {
            // Regression for #302: a registry-cached `latest` containing manifest-
            // structural characters must never be written verbatim into a `TextEdit`.
            let content = "serde = \"1.0.0\"\n";
            let pr = parse_result(vec![dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0\", \"evil\": \"true"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(edits.is_empty());
        }

        #[test]
        fn test_requirement_already_accepts_latest_is_not_counted() {
            // "^1.0" already accepts "1.2.0" per the default `is_bounded_requirement_up_to_date`,
            // so no edit is produced even though `latest` differs from the source text.
            let content = "serde = \"^1.0\"\n";
            let pr = parse_result(vec![dep("serde", Some("^1.0"), Some(range(0, 9, 0, 13)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.2.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(edits.is_empty());
        }

        #[test]
        fn test_formatter_is_requirement_up_to_date_override_is_honored() {
            // With the trait default, "1.0.0" satisfying "1.0.0" would be up to date.
            // `FloorFormatter` overrides the hook to always report outdated, proving
            // `collect_update_all_edits` calls through the formatter, not the default.
            let content = r#"pkg = "1.0.0""#;
            let pr = parse_result(vec![dep("pkg", Some("1.0.0"), Some(range(0, 7, 0, 12)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("pkg"),
                PackageVersions::latest_only("1.0.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &FloorFormatter,
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert_eq!(edits.len(), 1);
            assert_eq!(edits[0].new_text, "1.0.0-forced");
        }

        #[test]
        fn test_no_op_edit_is_excluded() {
            // M2: a formatter can decide a requirement has no single unambiguous rewrite and
            // return it unchanged (e.g. `deps-gradle`'s `{strictly}!!{preferred}` shorthand).
            // Without a no-op guard this dependency is "fixed" by the lens while applying nothing.
            struct NoOpFormatter;
            impl PackageNaming for NoOpFormatter {}

            impl PackageRendering for NoOpFormatter {
                fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
                    version.to_string()
                }

                fn package_url(&self, name: &PackageName) -> String {
                    format!("https://example.com/{}", name.as_str())
                }

                fn format_version_replacing(
                    &self,
                    _version: &ConcreteVersion,
                    current: RecognisedRequirement<'_>,
                ) -> String {
                    current.as_str().to_string()
                }
            }

            impl RequirementResolution for NoOpFormatter {
                fn is_bounded_requirement_up_to_date(
                    &self,
                    _requirement: BoundedVersionReq<'_>,
                    _latest: &ConcreteVersion,
                ) -> bool {
                    false
                }
            }

            impl DiagnosticMessages for NoOpFormatter {}

            impl DiagnosticPolicy for NoOpFormatter {}

            impl SourcePolicy for NoOpFormatter {}

            impl OsvNaming for NoOpFormatter {}

            impl DependencyFormatter for NoOpFormatter {
                type Dep = UaeDep;
            }

            let content = r#"pkg = "1.0.0""#;
            let pr = parse_result(vec![dep("pkg", Some("1.0.0"), Some(range(0, 7, 0, 12)))]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("pkg"),
                PackageVersions::latest_only("1.2.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &NoOpFormatter,
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(edits.is_empty());
        }

        #[test]
        fn test_guard_rejects_span_that_is_not_the_requirement() {
            // Simulates the Maven `${property}` class: version_range spans a reference,
            // version_requirement is the already-resolved value.
            let content = "<version>${slf4j.version}</version>";
            let pr = parse_result(vec![dep(
                "slf4j-api",
                Some("2.0.16"),
                Some(range(0, 9, 0, 25)),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("slf4j-api"),
                PackageVersions::latest_only("2.1.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(
                edits.is_empty(),
                "a version_range spanning a property reference must not be edited"
            );
        }

        #[test]
        fn test_guard_accepts_whitespace_only_difference() {
            // PyPI's pep508 round-trip: `version_requirement()` is normalized to
            // ">=1.7, <2.0" while `version_range` still spans the un-normalized source.
            let content = "pkg>=1.7,<2.0";
            let pr = parse_result(vec![dep(
                "pkg",
                Some(">=1.7, <2.0"),
                Some(range(0, 3, 0, 13)),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("pkg"),
                PackageVersions::latest_only("3.0.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert_eq!(edits.len(), 1, "whitespace-only divergence must not skip");
        }

        #[test]
        fn test_guard_accepts_nuget_bracket_wrap() {
            // NuGet wraps a bare source version as the requirement: source "1.0.0" ->
            // requirement "[1.0.0]". The guard's bracket branch is the exact inverse.
            let content = r#"<PackageReference Include="Newtonsoft.Json" Version="1.0.0" />"#;
            let pr = parse_result(vec![dep(
                "Newtonsoft.Json",
                Some("[1.0.0]"),
                Some(range(0, 53, 0, 58)),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("Newtonsoft.Json"),
                PackageVersions::latest_only("13.0.3"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER
                    .with_every_requirement_recognised()
                    .for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert_eq!(
                edits.len(),
                1,
                "NuGet's bracket-wrapped requirement must be kept"
            );
        }

        #[test]
        fn test_guard_accepts_nuget_already_bracketed_source() {
            // Guard wraps only the slice, not both operands: NuGet's parser wraps
            // unconditionally, so an already-bracketed source `Version="[1.0.0]"` still
            // yields `[[1.0.0]]`. A symmetric strip would falsely reject this dependency.
            let content = r#"<PackageReference Include="Newtonsoft.Json" Version="[1.0.0]" />"#;
            let pr = parse_result(vec![dep(
                "Newtonsoft.Json",
                Some("[[1.0.0]]"),
                Some(range(0, 53, 0, 60)),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("Newtonsoft.Json"),
                PackageVersions::latest_only("13.0.3"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER
                    .with_every_requirement_recognised()
                    .for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert_eq!(
                edits.len(),
                1,
                "an already-bracketed NuGet source must not be falsely rejected"
            );
        }

        #[test]
        fn test_guard_accepts_nuget_open_ended_lower_bound_spelling() {
            // Another double-bracket NuGet spelling from §4.4's table: source
            // "[1.0.0,]" (open-ended lower bound) wraps to requirement "[[1.0.0,]]".
            let content = r#"<PackageReference Include="Newtonsoft.Json" Version="[1.0.0,]" />"#;
            let pr = parse_result(vec![dep(
                "Newtonsoft.Json",
                Some("[[1.0.0,]]"),
                Some(range(0, 53, 0, 61)),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("Newtonsoft.Json"),
                PackageVersions::latest_only("13.0.3"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER
                    .with_every_requirement_recognised()
                    .for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert_eq!(
                edits.len(),
                1,
                "the open-ended-lower-bound NuGet spelling must not be falsely rejected"
            );
        }

        #[test]
        fn test_guard_accepts_nuget_exclusive_upper_bound_spelling() {
            // Third double-bracket NuGet spelling from §4.4's table: source
            // "[1.0,2.0)" (exclusive upper bound) wraps to requirement "[[1.0,2.0)]".
            let content = r#"<PackageReference Include="Newtonsoft.Json" Version="[1.0,2.0)" />"#;
            let pr = parse_result(vec![dep(
                "Newtonsoft.Json",
                Some("[[1.0,2.0)]"),
                Some(range(0, 53, 0, 62)),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("Newtonsoft.Json"),
                PackageVersions::latest_only("13.0.3"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER
                    .with_every_requirement_recognised()
                    .for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert_eq!(
                edits.len(),
                1,
                "the exclusive-upper-bound NuGet spelling must not be falsely rejected"
            );
        }

        #[test]
        fn test_guard_rejects_bracketed_interval_against_unbracketed_requirement() {
            // Regression for the old (broken) symmetric-strip rule, which would wrongly match
            // `[1.0,2.0]` against unbracketed `1.0,2.0`; the wrap-the-slice rule still doesn't match.
            let content = "<version>[1.0,2.0]</version>";
            let pr = parse_result(vec![dep(
                "interval-dep",
                Some("1.0,2.0"),
                Some(range(0, 9, 0, 18)),
            )]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("interval-dep"),
                PackageVersions::latest_only("3.0.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert!(
                edits.is_empty(),
                "a bracketed interval span must not match an unbracketed requirement"
            );
        }

        #[test]
        fn test_invariant_edit_count_matches_diagnostic_count_when_guard_is_noop() {
            // On a fixture where every span already equals its requirement (the guard is
            // a no-op), the edit count must equal the diagnostic count — same predicate.
            let content = "serde = \"1.0.0\"\ntokio = \"^1.5\"\nunknown = \"1.0.0\"\n";
            let pr = parse_result(vec![
                dep("serde", Some("1.0.0"), Some(range(0, 9, 0, 14))),
                dep("tokio", Some("^1.5"), Some(range(1, 9, 1, 13))),
                dep("unknown", Some("1.0.0"), Some(range(2, 11, 2, 16))),
            ]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("2.0.0"),
            );
            cached.insert(
                NormalizedName::for_test("tokio"),
                PackageVersions::latest_only("1.9.0"),
            );
            let resolved = HashMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let edits = collect_update_all_edits(
                &pr,
                content,
                versions,
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            let diagnostics = generate_diagnostics_from_cache(
                &pr,
                versions,
                &MOCK_FORMATTER.for_dependency(),
                pr.uri(),
                crate::FreshnessSettings::default(),
                DiagnosticSeverities::default(),
                PublishTime::now(),
            );
            let newer_version_diagnostics = diagnostics
                .iter()
                .filter(|d| d.message().contains("Newer version available"))
                .count();

            assert_eq!(edits.len(), newer_version_diagnostics);
            assert_eq!(edits.len(), 1);
        }

        #[test]
        fn test_overlapping_edits_are_dropped_keeping_the_first() {
            let content = "aaaa = \"1.0.0\"\n";
            // Two dependencies whose declared version_range identically overlaps —
            // synthesizes the protocol-violation case the sort+assert guard exists for.
            let pr = parse_result(vec![
                dep("aaaa", Some("1.0.0"), Some(range(0, 8, 0, 13))),
                dep("aaaa-dup", Some("1.0.0"), Some(range(0, 8, 0, 13))),
            ]);
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("aaaa"),
                PackageVersions::latest_only("2.0.0"),
            );
            cached.insert(
                NormalizedName::for_test("aaaa-dup"),
                PackageVersions::latest_only("3.0.0"),
            );
            let resolved = HashMap::new();

            let edits = collect_update_all_edits(
                &pr,
                content,
                VersionData::new(&cached, &resolved),
                crate::FreshnessSettings::Disabled,
                &MOCK_FORMATTER.for_dependency(),
                &|_: &str| None,
                crate::edit::UpdateScope::All,
            );
            assert_eq!(edits.len(), 1, "the overlapping later edit must be dropped");
        }
    }

    mod pin_all_to_sha_lens_tests {
        use super::*;

        fn noun() -> PinNoun {
            PinNoun {
                singular: "action",
                plural: "actions",
            }
        }

        #[test]
        fn test_zero_count_returns_no_lens() {
            let uri = crate::test_util::test_uri("/repo/.github/workflows/ci.yml");
            assert!(build_pin_all_to_sha_lens(0, noun(), &uri).is_none());
        }

        #[test]
        fn test_singular_title_for_one() {
            let uri = crate::test_util::test_uri("/repo/.github/workflows/ci.yml");
            let lens = build_pin_all_to_sha_lens(1, noun(), &uri).unwrap();
            let command = lens.command.unwrap();
            assert_eq!(command.title, "Pin 1 action to commit SHA");
            assert_eq!(command.command, PIN_ALL_TO_SHA_COMMAND_ID);
        }

        #[test]
        fn test_plural_title_for_n() {
            let uri = crate::test_util::test_uri("/repo/.github/workflows/ci.yml");
            let lens = build_pin_all_to_sha_lens(3, noun(), &uri).unwrap();
            assert_eq!(lens.command.unwrap().title, "Pin 3 actions to commit SHA");
        }

        #[test]
        fn test_command_arguments_carry_uri() {
            let uri = crate::test_util::test_uri("/repo/.github/workflows/ci.yml");
            let lens = build_pin_all_to_sha_lens(1, noun(), &uri).unwrap();
            let command = lens.command.unwrap();
            let args = command.arguments.expect("command has arguments");
            assert_eq!(args[0]["uri"], uri.as_str());
        }

        #[test]
        fn test_trait_default_returns_empty() {
            use crate::{EcosystemBase as _, TypedEcosystem as _};

            struct DefaultEcosystem;
            impl crate::ecosystem::private::Sealed for DefaultEcosystem {}
            impl crate::ecosystem::EcosystemBase for DefaultEcosystem {
                fn ecosystem_id(&self) -> crate::EcosystemId {
                    crate::EcosystemId::Cargo
                }

                fn display_name(&self) -> &'static str {
                    "Default"
                }

                fn manifest_filenames(&self) -> &[&'static str] {
                    &[]
                }

                fn registry(&self) -> std::sync::Arc<dyn crate::Registry> {
                    unimplemented!()
                }

                fn completion_insert_text(
                    &self,
                    _metadata: &dyn crate::Metadata,
                ) -> Option<String> {
                    unimplemented!()
                }
            }

            crate::impl_stub_typed_ecosystem!(DefaultEcosystem);

            let eco = DefaultEcosystem;
            let cached = std::collections::HashMap::new();
            let resolved = std::collections::HashMap::new();
            let pr = crate::test_util::stub_parse_result(0);

            let edits = eco.pin_all_to_sha_edits(
                crate::ParsedView::new(&pr),
                VersionData::new(&cached, &resolved),
            );
            assert!(edits.is_empty());
            assert_eq!(eco.pin_all_to_sha_noun().singular, "ref");
            assert_eq!(eco.pin_all_to_sha_noun().plural, "refs");
        }
    }
}
