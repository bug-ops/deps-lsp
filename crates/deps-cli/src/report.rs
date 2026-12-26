//! `CheckReport`/`CheckFinding`/`Category`/`FailOnPolicy` and the classification
//! orchestrator that assembles one manifest's [`deps_core::VersionData`].
//!
//! It then calls its ecosystem's [`deps_core::ParsedManifest::generate_diagnostics`] — the
//! identical call `deps-lsp`'s `handlers/diagnostics.rs` makes.
//!
//! Every outdated/yanked/vulnerable/unsatisfiable/deprecated verdict is decided by
//! [`deps_engine::classify`] or by `generate_diagnostics` itself; nothing in this module
//! re-derives a verdict from raw registry/lockfile/OSV data (spec 062 FR-005). `Category`
//! stays in this crate rather than `deps_core` per `specs/062-cli-check-mode/plan.md`'s
//! `[NEEDS CLARIFICATION: O-4]` marker — see that doc before moving it.

mod inspect;

pub use inspect::{
    Anchor, DependencyFacts, InspectDepth, ManifestInspection, TrustFacts, inspect_manifest,
};

use deps_core::diagnostic::{Diagnostic, DiagnosticKind, Severity};
use deps_core::lsp_helpers::{redact_name_for_diagnostic, redact_requirement_for_diagnostic};
use deps_core::osv::{
    AdvisoryCount, CoverageGap, LockPresence, LockResolution, MAX_LOCK_ALTERNATIVES, OsvClient,
    OsvId, ScanOutcome, SkipReason, VulnKey, VulnKeys, VulnSeverity, VulnerabilityMap,
};
use deps_core::policy_config::{OsvChecks, PolicyConfig};
use deps_core::position::Range;
use deps_core::{
    Dependency, Ecosystem, EcosystemId, HttpCache, InvalidDeclarationOccurrence,
    InvalidDeclarationReason, ParsedManifest,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

/// A category a [`CheckFinding`] can be classified into.
///
/// The eleven `--fail-on` category tokens: the seven FR-009 defines, plus [`Category::Other`] (#1733),
/// [`Category::ShaCommentMismatch`] (#1748), [`Category::UnknownRef`] (#1766) and
/// [`Category::Quarantined`] (#2324).
///
/// `Other` covers a `generate_diagnostics` finding that matches none of the ten specific categories (an
/// "Unknown package", a collapsed registry-lookup failure, or a
/// workspace-registry/offline/dependency-count notice). It is selectable via
/// `--fail-on other` (which therefore fails any manifest without a lock file and every
/// offline run, as those notices are `Other`) but is not in
/// [`FailOnPolicy::default_categories`] — it exists so [`CheckFinding`] stays a 1:1 mapping of
/// every diagnostic `generate_diagnostics` produced, per spec 062 `tasks.md` T020, rather than
/// silently dropping findings this crate cannot classify.
///
/// `Serialize`/`Deserialize` (#1626, manual impls below [`Self::as_str`]) produce/accept the
/// exact same tokens as [`Self::as_str`] — used directly as
/// `crate::format::json::FindingDocument::category` and as the
/// `crate::format::json::ReportDocument::summary` map key, so the JSON wire format never
/// stringly-types this closed set.
///
/// # Examples
///
/// ```
/// use deps_cli::report::Category;
///
/// assert_eq!(Category::MutableRefPin.as_str(), "mutable-ref");
/// assert_eq!(Category::License.as_str(), "license");
/// assert_eq!(Category::ShaCommentMismatch.as_str(), "sha-comment-mismatch");
/// assert_eq!(Category::UnknownRef.as_str(), "unknown-ref");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, clap::ValueEnum)]
pub enum Category {
    /// A newer version is published for a dependency's declared requirement.
    Outdated,
    /// The in-use (or only-satisfying) version has been yanked/retracted.
    Yanked,
    /// A known OSV advisory affects the in-use version.
    Vulnerable,
    /// No published version satisfies the declared requirement.
    Unsatisfiable,
    /// Pinned to a mutable ref (tag/branch) instead of a commit SHA (GitHub Actions/GitLab
    /// CI).
    #[value(name = "mutable-ref")]
    MutableRefPin,
    /// A SHA pin's trailing version comment is not confirmed by the repository's tag index
    /// (GitHub Actions/GitLab CI).
    #[value(name = "sha-comment-mismatch")]
    ShaCommentMismatch,
    /// A tag pin's ref is neither a published tag nor a branch of the repository
    /// (GitHub Actions/GitLab CI).
    #[value(name = "unknown-ref")]
    UnknownRef,
    /// The resolved license violates the configured allow/deny policy.
    License,
    /// The registry reports the package itself as deprecated/abandoned.
    Deprecated,
    /// The registry reports the package as quarantined (e.g. PEP 792 `quarantined`).
    Quarantined,
    /// A finding that does not map to any category above.
    Other,
}

impl Category {
    /// The FR-009 wire token for this category (`table`/`json` output and `--fail-on`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outdated => "outdated",
            Self::Yanked => "yanked",
            Self::Vulnerable => "vulnerable",
            Self::Unsatisfiable => "unsatisfiable",
            Self::MutableRefPin => "mutable-ref",
            Self::ShaCommentMismatch => "sha-comment-mismatch",
            Self::UnknownRef => "unknown-ref",
            Self::License => "license",
            Self::Deprecated => "deprecated",
            Self::Quarantined => "quarantined",
            Self::Other => "other",
        }
    }

    /// A one-line human-readable description, longer than [`Self::as_str`]'s wire token —
    /// used as SARIF rule metadata (`crate::format::sarif`) for a rule that only has
    /// category-level granularity (no finer diagnostic code). Deliberately close in wording
    /// to each variant's own doc comment above (both describe the same category, and SARIF's
    /// `shortDescription` is meant to read like ordinary documentation prose) rather than a
    /// genuinely distinct text written just to avoid the overlap.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::report::Category;
    ///
    /// assert_eq!(
    ///     Category::Vulnerable.description(),
    ///     "A known security advisory affects the in-use version."
    /// );
    /// assert_eq!(
    ///     Category::License.description(),
    ///     "The resolved license violates the configured allow/deny policy."
    /// );
    /// ```
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Outdated => {
                "A newer version is published for the dependency's declared requirement."
            }
            Self::Yanked => "The in-use version has been yanked or retracted from the registry.",
            Self::Vulnerable => "A known security advisory affects the in-use version.",
            Self::Unsatisfiable => "No published version satisfies the declared requirement.",
            Self::MutableRefPin => {
                "Pinned to a mutable ref (tag or branch) instead of a commit SHA."
            }
            Self::ShaCommentMismatch => {
                "The version comment next to a SHA pin is not confirmed by the repository's tag index."
            }
            Self::UnknownRef => {
                "The ref of a tag pin is neither a published tag nor a branch of the repository."
            }
            Self::License => "The resolved license violates the configured allow/deny policy.",
            Self::Deprecated => {
                "The registry reports the package itself as deprecated or abandoned."
            }
            Self::Quarantined => "The registry reports the package as quarantined.",
            Self::Other => "A finding that does not map to any of the other categories.",
        }
    }
}

impl std::fmt::Display for Category {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// Manual `Serialize`/`Deserialize` (#1626), not `#[derive(Serialize)]` +
// `#[serde(rename_all = ...)]`: the derived unit-variant `Serialize` impl
// (`serialize_unit_variant`) was empirically reproduced to make
// `insta::assert_json_snapshot!` panic ("cannot serialize maps without string keys to JSON")
// when this type was used as a raw `BTreeMap` key. `ReportDocument::summary` now serializes
// through its own `serialize_with` (`serialize_summary_lexicographically`) instead of relying
// on this impl for its keys, but this `serialize_str` impl is kept so `Category` still reads
// as a plain string in every other context (the `FindingDocument::category` field, and
// `summary`'s `Deserialize` side).
impl serde::Serialize for Category {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for Category {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = String::deserialize(deserializer)?;
        match token.as_str() {
            "outdated" => Ok(Self::Outdated),
            "yanked" => Ok(Self::Yanked),
            "vulnerable" => Ok(Self::Vulnerable),
            "unsatisfiable" => Ok(Self::Unsatisfiable),
            "mutable-ref" => Ok(Self::MutableRefPin),
            "sha-comment-mismatch" => Ok(Self::ShaCommentMismatch),
            "unknown-ref" => Ok(Self::UnknownRef),
            "license" => Ok(Self::License),
            "deprecated" => Ok(Self::Deprecated),
            "quarantined" => Ok(Self::Quarantined),
            "other" => Ok(Self::Other),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &[
                    "outdated",
                    "yanked",
                    "vulnerable",
                    "unsatisfiable",
                    "mutable-ref",
                    "sha-comment-mismatch",
                    "unknown-ref",
                    "license",
                    "deprecated",
                    "quarantined",
                    "other",
                ],
            )),
        }
    }
}

/// One reported issue, derived 1:1 from a [`Diagnostic`] `generate_diagnostics` produced.
#[derive(Debug, Clone)]
pub struct CheckFinding {
    /// Which ecosystem's manifest this finding came from.
    pub ecosystem: EcosystemId,
    /// Path to the manifest, relative to the walked root when discovered by [`crate::walk`].
    /// Passed through `crate::sanitize::sanitize_path_for_display` (#1299) at `to_finding`
    /// construction time, so a raw ANSI escape byte or bidi-override character embedded in
    /// the walked path never reaches the table or JSON sink unescaped. Every other
    /// `deps-cli` warning sink sanitizes at its own construction boundary the same way — see
    /// that module's doc.
    pub manifest_path: PathBuf,
    /// The dependency's declared name, when a manifest occurrence's range matched the
    /// diagnostic's own range. `None` for a document-level finding not anchored to one
    /// dependency (e.g. an offline/dependency-count notice). Passed through
    /// [`deps_core::lsp_helpers::redact_name_for_diagnostic`] (#1242, #1246), so this is
    /// never the raw manifest value.
    pub dependency_name: Option<String>,
    /// The dependency's declared version requirement, when known. Passed through
    /// [`deps_core::lsp_helpers::redact_requirement_for_diagnostic`] (#1258, #1300), so this
    /// is never the raw manifest value either.
    pub requirement: Option<String>,
    /// What the producing diagnostic reported. [`Self::category`] and [`Self::code`] are both
    /// derived from it, so they can never disagree (#1784).
    pub kind: DiagnosticKind,
    /// The advisory's own `https://osv.dev/vulnerability/{id}` page, when [`Self::kind`] is
    /// [`DiagnosticKind::Advisory`] — sourced from the diagnostic's `code_description.href` (already
    /// `Uri`-parsed and validated by `deps_core::lsp_helpers::diagnostics::
    /// push_vulnerability_diagnostics` before it ever reaches a `Diagnostic`), not
    /// re-derived from the id — the authoritative URL OSV itself gave us, rather than a
    /// second, redundant formula that could drift from it. `None` whenever `code_description`
    /// is absent (every non-advisory finding, and the rare case where OSV's own `url` failed
    /// `Uri` parsing upstream).
    pub advisory_url: Option<String>,
    /// What this manifest's OSV scan fetched about the advisory [`Self::kind`] names (issue
    /// #1077 C2): looked up by advisory id from the same scan results `generate_diagnostics`
    /// consumed, not re-derived from [`Self::severity`] (the three-bucket [`Severity`] `code`
    /// already collapsed into is too coarse to recover a CVSS-style grade from). `None` for
    /// every non-advisory finding, and for an advisory id this run's scan did not itself
    /// fetch (e.g. a stale id from a formatter that does not source it from a live scan).
    pub advisory: Option<AdvisoryFacts>,
    /// The diagnostic's severity.
    pub severity: Severity,
    /// The diagnostic's range within the manifest.
    pub range: Range,
    /// The diagnostic's human-readable message.
    pub message: String,
}

impl CheckFinding {
    /// The `--fail-on` category, classified from [`Self::kind`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::report::{Category, CheckFinding};
    /// use deps_core::EcosystemId;
    /// use deps_core::diagnostic::{DiagnosticKind, Severity};
    /// use deps_core::position::Range;
    /// use std::path::PathBuf;
    ///
    /// let finding = CheckFinding {
    ///     ecosystem: EcosystemId::Cargo,
    ///     manifest_path: PathBuf::from("Cargo.toml"),
    ///     dependency_name: None,
    ///     requirement: None,
    ///     kind: DiagnosticKind::Yanked,
    ///     advisory_url: None,
    ///     advisory: None,
    ///     severity: Severity::Warning,
    ///     range: Range::default(),
    ///     message: "yanked".to_string(),
    /// };
    /// assert_eq!(finding.category(), Category::Yanked);
    /// ```
    #[must_use]
    pub const fn category(&self) -> Category {
        classify(&self.kind)
    }

    /// The stable wire code derived from [`Self::kind`]: an OSV advisory id for a vulnerability
    /// finding, a fixed sentinel for the other coded kinds, `None` for the rest.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.kind.code()
    }
}

/// What one scanned advisory contributes to a [`CheckFinding`]: its severity bucket and its own
/// sanitized one-line text.
///
/// The text is [`deps_core::lsp_helpers::advisory_text`], so unlike [`CheckFinding::message`] it
/// never carries a per-dependency note such as a sibling-tag match and is safe as a rule-level
/// description.
///
/// # Examples
///
/// ```
/// use deps_cli::report::AdvisoryFacts;
/// use deps_core::osv::VulnSeverity;
///
/// let facts = AdvisoryFacts {
///     severity: VulnSeverity::High,
///     text: "RUSTSEC-2024-0001: summary".to_string(),
/// };
/// assert_eq!(facts.severity, VulnSeverity::High);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryFacts {
    /// The OSV-derived severity bucket.
    pub severity: VulnSeverity,
    /// The advisory's own `id: summary` text.
    pub text: String,
}

/// The full result of one `check` invocation.
#[derive(Debug, Clone, Default)]
pub struct CheckReport {
    /// Every finding produced across every walked manifest.
    pub findings: Vec<CheckFinding>,
}

impl CheckReport {
    /// Per-category finding counts, derived from [`Self::findings`] rather than kept as
    /// separately mutated state (spec 062 tasks.md T020).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::report::{Category, CheckFinding, CheckReport};
    /// use deps_core::EcosystemId;
    /// use deps_core::diagnostic::{DiagnosticKind, Severity};
    /// use deps_core::position::Range;
    /// use std::path::PathBuf;
    ///
    /// let report = CheckReport {
    ///     findings: vec![CheckFinding {
    ///         ecosystem: EcosystemId::Cargo,
    ///         manifest_path: PathBuf::from("Cargo.toml"),
    ///         dependency_name: Some("serde".to_string()),
    ///         requirement: Some("1.0".to_string()),
    ///         kind: DiagnosticKind::Outdated,
    ///         advisory_url: None,
    ///         advisory: None,
    ///         severity: Severity::Hint,
    ///         range: Range::default(),
    ///         message: "Newer version available: 1.1".to_string(),
    ///     }],
    /// };
    /// assert_eq!(report.summary().get(&Category::Outdated), Some(&1));
    /// ```
    #[must_use]
    pub fn summary(&self) -> BTreeMap<Category, usize> {
        let mut counts = BTreeMap::new();
        for finding in &self.findings {
            *counts.entry(finding.category()).or_insert(0_usize) += 1;
        }
        counts
    }
}

/// One `--fail-on` token: a finding [`Category`], or the run-level `unchecked` gate (#1946).
///
/// `unchecked` is not a category: no [`CheckFinding`] carries it, so the clap value set is built
/// by hand from [`Category`]'s own variants plus this extra token.
///
/// # Examples
///
/// ```
/// use clap::ValueEnum;
/// use deps_cli::report::{Category, FailOnToken};
///
/// assert!(FailOnToken::value_variants().contains(&FailOnToken::Unchecked));
/// assert!(FailOnToken::value_variants().contains(&FailOnToken::Category(Category::Vulnerable)));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOnToken {
    /// Fail on findings of this category.
    Category(Category),
    /// Fail when vulnerability data was not checked for at least one dependency.
    Unchecked,
}

static FAIL_ON_TOKENS: LazyLock<Vec<FailOnToken>> = LazyLock::new(|| {
    <Category as clap::ValueEnum>::value_variants()
        .iter()
        .copied()
        .map(FailOnToken::Category)
        .chain(std::iter::once(FailOnToken::Unchecked))
        .collect()
});

impl clap::ValueEnum for FailOnToken {
    fn value_variants<'a>() -> &'a [Self] {
        FAIL_ON_TOKENS.as_slice()
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        match self {
            Self::Category(category) => clap::ValueEnum::to_possible_value(category),
            Self::Unchecked => Some(
                clap::builder::PossibleValue::new("unchecked")
                    .help("also fail when vulnerability data was not checked for a dependency"),
            ),
        }
    }
}

/// Whether unchecked vulnerability coverage turns into an exit-1 policy violation (#1946).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageGate {
    /// Coverage gaps are reported on stderr only.
    Ignore,
    /// Any coverage gap, or a run with vulnerability scanning inactive, fails the run.
    Fail,
}

/// The set of categories that turn at least one matching [`CheckFinding`] into a
/// process-exit-1 policy violation (FR-009/FR-010), plus the strict [`CoverageGate`].
#[derive(Debug, Clone)]
pub struct FailOnPolicy {
    categories: Vec<Category>,
    coverage: CoverageGate,
}

impl FailOnPolicy {
    /// Builds a policy from an explicit category list, with the coverage gate off.
    #[must_use]
    pub const fn new(categories: Vec<Category>) -> Self {
        Self {
            categories,
            coverage: CoverageGate::Ignore,
        }
    }

    /// Builds a policy from parsed `--fail-on` tokens.
    ///
    /// `unchecked` is additive: the explicit category tokens are used when any are present,
    /// otherwise [`Self::default_categories`] stays in force, and `unchecked` only switches the
    /// coverage gate on. `--fail-on unchecked` therefore keeps
    /// `vulnerable,yanked,unsatisfiable,quarantined`, while `--fail-on outdated,unchecked` fails on
    /// `outdated` plus the gate.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::report::{Category, CoverageGate, FailOnPolicy, FailOnToken};
    ///
    /// let policy = FailOnPolicy::from_tokens(&[FailOnToken::Unchecked]);
    /// assert!(policy.categories().contains(&Category::Vulnerable));
    /// assert_eq!(policy.coverage_gate(), CoverageGate::Fail);
    ///
    /// let policy = FailOnPolicy::from_tokens(&[
    ///     FailOnToken::Category(Category::Outdated),
    ///     FailOnToken::Unchecked,
    /// ]);
    /// assert_eq!(policy.categories(), [Category::Outdated]);
    /// assert_eq!(policy.coverage_gate(), CoverageGate::Fail);
    /// ```
    #[must_use]
    pub fn from_tokens(tokens: &[FailOnToken]) -> Self {
        let categories: Vec<Category> = tokens
            .iter()
            .filter_map(|token| match token {
                FailOnToken::Category(category) => Some(*category),
                FailOnToken::Unchecked => None,
            })
            .collect();
        let coverage = if tokens.contains(&FailOnToken::Unchecked) {
            CoverageGate::Fail
        } else {
            CoverageGate::Ignore
        };
        let mut policy = if categories.is_empty() {
            Self::default_categories()
        } else {
            Self::new(categories)
        };
        policy.coverage = coverage;
        policy
    }

    /// Whether unchecked coverage fails the run.
    #[must_use]
    pub const fn coverage_gate(&self) -> CoverageGate {
        self.coverage
    }

    /// Whether the strict coverage gate fires for this run: some dependency's vulnerability data
    /// was not checked, or vulnerability scanning never ran at all (offline, or disabled in
    /// the config), which leaves every dependency unchecked.
    #[must_use]
    pub fn coverage_violated(&self, coverage: &OsvCoverage, osv: OsvChecks) -> bool {
        match self.coverage {
            CoverageGate::Ignore => false,
            CoverageGate::Fail => coverage.unchecked() > 0 || !osv.is_active(),
        }
    }

    /// Whether the run fails because the OSV query itself failed for some dependency while
    /// [`Category::Vulnerable`] is gated (#1963): without it a broken OSV connection would look
    /// identical to a clean scan. Independent of the `unchecked` token.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::report::{FailOnPolicy, OsvCoverage};
    ///
    /// let failed = OsvCoverage::default().with_query_failed(1);
    /// assert!(FailOnPolicy::default_categories().scan_failure_violated(&failed));
    /// assert!(!FailOnPolicy::default_categories().scan_failure_violated(&OsvCoverage::default()));
    /// ```
    #[must_use]
    pub fn scan_failure_violated(&self, coverage: &OsvCoverage) -> bool {
        self.gates_vulnerable() && coverage.query_failed() > 0
    }

    /// Whether [`Category::Vulnerable`] findings fail the run.
    #[must_use]
    pub fn gates_vulnerable(&self) -> bool {
        self.categories.contains(&Category::Vulnerable)
    }

    /// The default policy (FR-010): `vulnerable,yanked,unsatisfiable,quarantined` — the
    /// categories that represent a broken or unsafe build, as opposed to advisory-only categories.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::report::{Category, FailOnPolicy};
    ///
    /// let policy = FailOnPolicy::default_categories();
    /// assert!(policy.categories().contains(&Category::Vulnerable));
    /// assert!(!policy.categories().contains(&Category::Outdated));
    /// ```
    #[must_use]
    pub fn default_categories() -> Self {
        Self::new(vec![
            Category::Vulnerable,
            Category::Yanked,
            Category::Unsatisfiable,
            Category::Quarantined,
        ])
    }

    /// The categories this policy fails on.
    #[must_use]
    pub fn categories(&self) -> &[Category] {
        &self.categories
    }

    /// Whether any finding in `findings` matches this policy.
    #[must_use]
    pub fn matches(&self, findings: &[CheckFinding]) -> bool {
        findings
            .iter()
            .any(|finding| self.categories.contains(&finding.category()))
    }
}

/// The stderr notes a run prints about probes that went unanswered, in print order.
///
/// The ref-probe note (spec 086 FR-030) appears only when the run gates on
/// [`Category::UnknownRef`], since otherwise nothing depends on the answers; the identity
/// lookup note (spec 088 FR-019) always appears, because the affected dependencies fall back to
/// their source-control version whatever the gate. Neither changes the exit code.
///
/// # Examples
///
/// ```
/// use deps_cli::report::{Category, FailOnPolicy, probe_notes};
/// use deps_core::lsp_helpers::ProbeReport;
/// use deps_engine::probe::ProbeSummary;
///
/// let mut summary = ProbeSummary::default();
/// summary.add(&ProbeReport { inconclusive: 2, ..ProbeReport::default() });
/// assert!(probe_notes(&summary, &FailOnPolicy::default_categories()).is_empty());
/// let gated = FailOnPolicy::new(vec![Category::UnknownRef]);
/// assert_eq!(probe_notes(&summary, &gated).len(), 1);
/// ```
#[must_use]
pub fn probe_notes(
    summary: &deps_engine::probe::ProbeSummary,
    fail_on: &FailOnPolicy,
) -> Vec<String> {
    let ref_probes = fail_on
        .categories()
        .contains(&Category::UnknownRef)
        .then(|| summary.unanswered_note())
        .flatten();
    ref_probes
        .into_iter()
        .chain(summary.incomplete_identity_lookups_note())
        .collect()
}

/// How much of a run's vulnerability scan was skipped for a reason that leaves the dependency
/// unchecked (#1917, #1946): an unverified or private registry, or a scan that could not complete.
///
/// A skip is silent in the findings: without this, "no vulnerable findings" reads as "no known
/// vulnerabilities" when nothing was checked. Summed per run and reported once on stderr;
/// `--fail-on unchecked` turns [`Self::unchecked`] into an exit condition.
///
/// # Examples
///
/// ```
/// use deps_cli::report::OsvCoverage;
///
/// let mut run = OsvCoverage::default();
/// assert!(run.note().is_none());
/// run.add(&OsvCoverage::new(1, 0));
/// assert_eq!(
///     run.note().as_deref(),
///     Some("vulnerability data not checked for 1 dependency (registry not verified as a public mirror)")
/// );
/// run.add(&OsvCoverage::new(2, 0));
/// assert_eq!(
///     run.note().as_deref(),
///     Some("vulnerability data not checked for 3 dependencies (registry not verified as a public mirror)")
/// );
/// assert_eq!(run.unchecked(), 3);
/// ```
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OsvCoverage {
    /// One counter per [`CoverageGap`], indexed by its discriminant.
    gaps: [usize; CoverageGap::ALL.len()],
    invalid: InvalidDeclarationCounts,
}

/// Declarations no parser turned into a dependency, counted per cause so the stderr note names
/// the right one (#2524).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct InvalidDeclarationCounts {
    unreadable: usize,
    unresolved_import: usize,
    replaced_by_workspace: usize,
}

impl InvalidDeclarationCounts {
    const fn total(self) -> usize {
        self.unreadable + self.unresolved_import + self.replaced_by_workspace
    }

    const fn add(&mut self, other: Self) {
        self.unreadable += other.unreadable;
        self.unresolved_import += other.unresolved_import;
        self.replaced_by_workspace += other.replaced_by_workspace;
    }

    /// One note per non-zero cause, in a fixed order.
    fn notes(self) -> impl Iterator<Item = String> {
        [
            (self.unreadable, "that could not be read"),
            (
                self.unresolved_import,
                "whose imported file could not be checked",
            ),
            (self.replaced_by_workspace, "replaced by a workspace file"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, cause)| {
            let declarations = if count == 1 {
                "1 declaration".to_string()
            } else {
                format!("{count} declarations")
            };
            format!("vulnerability data not checked for {declarations} {cause}")
        })
    }
}

impl OsvCoverage {
    /// Coverage with `unverified_registry` dependencies skipped for an unverified registry and
    /// `scan_incomplete` dependencies whose scan could not complete.
    #[must_use]
    pub const fn new(unverified_registry: usize, scan_incomplete: usize) -> Self {
        let mut coverage = Self {
            gaps: [0; CoverageGap::ALL.len()],
            invalid: InvalidDeclarationCounts {
                unreadable: 0,
                unresolved_import: 0,
                replaced_by_workspace: 0,
            },
        };
        *coverage.slot(CoverageGap::UnverifiedRegistry) = unverified_registry;
        *coverage.slot(CoverageGap::ScanIncomplete) = scan_incomplete;
        coverage
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`gaps` has one element per `CoverageGap` discriminant"
    )]
    const fn slot(&mut self, gap: CoverageGap) -> &mut usize {
        &mut self.gaps[gap as usize]
    }

    const fn count(mut self, gap: CoverageGap) -> usize {
        *self.slot(gap)
    }

    /// This coverage with the `invalid` declarations no parser could turn into a dependency
    /// (#2387), so nothing about them was checked. Each [`InvalidDeclarationReason`] is
    /// counted under its own cause in [`Self::note`]; every one counts toward
    /// [`Self::unchecked`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::report::OsvCoverage;
    /// use deps_core::{InvalidDeclarationOccurrence, InvalidDeclarationReason, Range};
    ///
    /// let replaced = InvalidDeclarationOccurrence {
    ///     range: Range::default(),
    ///     key: "example.com/mod".to_string(),
    ///     reason: InvalidDeclarationReason::ReplacedByWorkspace,
    /// };
    /// let coverage = OsvCoverage::default().with_invalid_declarations(&[replaced]);
    /// assert_eq!(coverage.unchecked(), 1);
    /// assert_eq!(
    ///     coverage.note().as_deref(),
    ///     Some("vulnerability data not checked for 1 declaration replaced by a workspace file")
    /// );
    /// ```
    #[must_use]
    pub fn with_invalid_declarations(mut self, invalid: &[InvalidDeclarationOccurrence]) -> Self {
        let mut counts = InvalidDeclarationCounts::default();
        for occurrence in invalid {
            match occurrence.reason {
                InvalidDeclarationReason::MalformedCoordinate
                | InvalidDeclarationReason::MissingCoordinate
                | InvalidDeclarationReason::UnsupportedValue => counts.unreadable += 1,
                InvalidDeclarationReason::UnresolvedImport => counts.unresolved_import += 1,
                InvalidDeclarationReason::ReplacedByWorkspace => {
                    counts.replaced_by_workspace += 1;
                }
            }
        }
        self.invalid = counts;
        self
    }

    /// This coverage with `lock_alternatives_unchecked` dependencies whose other satisfying
    /// lock-file entries could not all be checked.
    #[must_use]
    pub const fn with_lock_alternatives_unchecked(
        mut self,
        lock_alternatives_unchecked: usize,
    ) -> Self {
        *self.slot(CoverageGap::LockAlternativesUnchecked) = lock_alternatives_unchecked;
        self
    }

    /// This coverage with `query_failed` dependencies whose OSV query failed.
    #[must_use]
    pub const fn with_query_failed(mut self, query_failed: usize) -> Self {
        *self.slot(CoverageGap::QueryFailed) = query_failed;
        self
    }

    /// Dependencies whose OSV query failed.
    #[must_use]
    pub const fn query_failed(&self) -> usize {
        self.count(CoverageGap::QueryFailed)
    }

    /// Counts the dependencies in `vulnerabilities` skipped for a [`CoverageGap`], given whether
    /// `lock` backed the manifest's version resolution; zero when the scan did not run.
    ///
    /// A dependency whose advisories are already reported but whose "+N or more" overflow is
    /// only a lower bound (more lock-file entries satisfy the requirement than were scanned)
    /// counts as an unchecked lock alternative too.
    #[must_use]
    pub fn from_vulnerabilities(
        vulnerabilities: Option<&VulnerabilityMap>,
        lock: LockPresence,
        unlocked: &HashSet<VulnKey>,
    ) -> Self {
        let mut coverage = Self::default();
        for (key, outcome) in vulnerabilities.into_iter().flat_map(|map| map.iter()) {
            if let Some(gap) = outcome_gap(outcome, key, lock, unlocked) {
                *coverage.slot(gap) += 1;
            }
        }
        coverage
    }

    /// Adds `count` dependencies that were never scanned because the manifest exceeded the
    /// per-document dependency cap.
    pub const fn add_truncated(&mut self, count: usize) {
        *self.slot(CoverageGap::ScanIncomplete) += count;
    }

    /// Whether `vulnerabilities` holds a [`SkipReason::NoConcreteVersion`] skip, the one reason
    /// whose [`CoverageGap`] depends on [`LockPresence`].
    #[must_use]
    pub fn needs_lock_presence(vulnerabilities: Option<&VulnerabilityMap>) -> bool {
        vulnerabilities.is_some_and(|map| {
            map.values().any(|outcome| {
                matches!(outcome, ScanOutcome::Skipped(SkipReason::NoConcreteVersion))
            })
        })
    }

    /// Adds another manifest's coverage into this run total.
    #[expect(
        clippy::indexing_slicing,
        reason = "`index` is below `CoverageGap::ALL.len()`"
    )]
    pub const fn add(&mut self, other: &Self) {
        let mut index = 0;
        while index < CoverageGap::ALL.len() {
            let gap = CoverageGap::ALL[index];
            *self.slot(gap) += other.count(gap);
            index += 1;
        }
        self.invalid.add(other.invalid);
    }

    /// Dependencies whose vulnerability data was not checked, across all gap classes.
    #[must_use]
    #[expect(
        clippy::indexing_slicing,
        reason = "`index` is below `CoverageGap::ALL.len()`"
    )]
    pub const fn unchecked(&self) -> usize {
        let mut total = self.invalid.total();
        let mut index = 0;
        while index < CoverageGap::ALL.len() {
            total += self.count(CoverageGap::ALL[index]);
            index += 1;
        }
        total
    }

    /// The stderr note for this run, or `None` when every dependency was either checked or
    /// skipped for a reason that needs no report.
    #[must_use]
    pub fn note(&self) -> Option<String> {
        let notes: Vec<String> = CoverageGap::ALL
            .into_iter()
            .filter_map(|gap| gap_note(gap, self.count(gap)))
            .chain(self.invalid.notes())
            .collect();
        (!notes.is_empty()).then(|| notes.join("; "))
    }

    /// The separate stderr warning for dependencies whose other satisfying lock-file entries
    /// were not all scanned, or `None` when none were affected.
    ///
    /// Kept apart from [`Self::note`] so a possibly missed advisory on a newer or older lock
    /// entry is not folded into the registry-coverage line. Human stderr only: the structured
    /// reports do not carry it. These dependencies still count toward [`Self::unchecked`], so
    /// `--fail-on unchecked` exits 1 for them.
    #[must_use]
    pub fn lock_alternatives_warning(&self) -> Option<String> {
        let count = self.count(CoverageGap::LockAlternativesUnchecked);
        (count > 0).then(|| {
            format!(
                "not every lock-file entry satisfying the requirement was checked for {} (only \
                 the {MAX_LOCK_ALTERNATIVES} entries nearest the in-use version were scanned \
                 when more satisfy it, or an entry's version could not be matched)",
                dependency_count(count)
            )
        })
    }
}

/// The [`OsvCoverage::note`] clause for `count` dependencies in `gap`.
///
/// [`CoverageGap::LockAlternativesUnchecked`] has none: it is reported by
/// [`OsvCoverage::lock_alternatives_warning`] instead.
fn gap_note(gap: CoverageGap, count: usize) -> Option<String> {
    if count == 0 {
        return None;
    }
    let dependencies = dependency_count(count);
    Some(match gap {
        CoverageGap::UnverifiedRegistry => format!(
            "vulnerability data not checked for {dependencies} (registry not verified as a \
             public mirror)"
        ),
        CoverageGap::PrivateRegistry => format!(
            "vulnerability data not checked for {dependencies} (bound to a private registry)"
        ),
        CoverageGap::ScanIncomplete => format!(
            "vulnerability scan incomplete for {dependencies} (result truncated, or a version or \
             tag lookup unresolved; set GITHUB_TOKEN/GITLAB_TOKEN to avoid rate-limited tag \
             lookups)"
        ),
        CoverageGap::UnqueryableRepository => format!(
            "vulnerability data not checked for {dependencies} (bound to a repository that cannot \
             be queried)"
        ),
        CoverageGap::QueryFailed => {
            format!("vulnerability data unavailable for {dependencies} (OSV query failed)")
        }
        CoverageGap::LockAlternativesUnchecked => return None,
        CoverageGap::InvalidAdvisoryRecord => format!(
            "vulnerability data incomplete for {dependencies} (the advisory source returned an \
             invalid record)"
        ),
    })
}

fn dependency_count(count: usize) -> String {
    match count {
        1 => "1 dependency".to_string(),
        _ => format!("{count} dependencies"),
    }
}

impl Default for FailOnPolicy {
    fn default() -> Self {
        Self::default_categories()
    }
}

/// Runtime handles and resolved policy shared across every manifest a `check` run classifies.
///
/// Built once in `main.rs` (or by an integration test) and passed by reference to
/// [`check_manifest`] for every discovered manifest.
#[derive(Clone)]
pub struct CheckContext {
    /// Shared HTTP cache for registry requests.
    pub cache: Arc<HttpCache>,
    /// Shared OSV.dev vulnerability scan client.
    pub osv: Arc<OsvClient>,
    /// Shared deps.dev client for GOSSIP cooldown findings (spec 074) — always constructed,
    /// regardless of `policy.gossip.enabled`; see `deps-cli::main::RuntimeHandles::deps_dev`'s
    /// doc for why. [`crate::analyze::analyze_manifest`] passes it through as
    /// `Option<&Arc<DepsDevClient>>`, `None` when GOSSIP is disabled.
    pub deps_dev: Arc<deps_core::DepsDevClient>,
    /// Shared lock-file cache, keyed by resolved lockfile path.
    pub lockfile_cache: Arc<deps_core::lockfile::LockFileCache>,
    /// The resolved policy configuration for this run.
    pub policy: PolicyConfig,
    /// Operator-supplied advisory exemptions (`check --advisory-exemptions`); never read from
    /// `deps.toml`.
    pub advisory_exemptions: Arc<deps_core::lsp_helpers::exemption::OperatorExemptions>,
}

/// Error running [`check_manifest`] for one manifest.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The manifest content could not be parsed by its ecosystem's parser.
    #[error("failed to parse {path}: {source}")]
    Parse {
        /// The manifest path that failed to parse.
        path: PathBuf,
        /// The underlying parse error.
        #[source]
        source: deps_core::DepsError,
    },
    /// `manifest_path` could not be represented as a file URI (e.g. a malformed or
    /// non-representable path on this platform).
    #[error("could not build a file URI for {path}")]
    InvalidPath {
        /// The manifest path that could not be converted.
        path: PathBuf,
    },
}

/// The result of classifying one manifest.
#[derive(Debug, Clone)]
pub struct ManifestCheckResult {
    /// Every finding produced for this manifest.
    pub findings: Vec<CheckFinding>,
    /// Whether at least one dependency's *version* registry fetch failed while not offline
    /// (FR-012) — the caller uses this to decide between exit 1 (policy violation over an
    /// otherwise complete report) and exit 2 (an incomplete report because a registry was
    /// unreachable).
    ///
    /// Deliberately does **not** cover a tier-3 license-source timeout (Dart/Swift/Gradle/
    /// Deno) — see [`Self::license_fetch_incomplete`] — a Maven Central outage while the
    /// version registry itself is fully reachable is a different failure with a different
    /// remediation (issue #1133 code-review finding #1), and conflating the two would mislead
    /// a caller inspecting this field into diagnosing the wrong system.
    pub registry_unreachable: bool,
    /// Whether at least one dependency's tier-3 license fetch (Dart/Swift/Gradle/Deno) timed
    /// out while not offline (issue #1133 code-review finding #1) — kept separate from
    /// [`Self::registry_unreachable`] since the two name genuinely different subsystems (the
    /// license source vs. the version registry), even though both feed the same exit-2
    /// "incomplete report" signal in `main.rs`. See
    /// `deps_engine::classify::license::TierThreeLicenseFetch::timed_out`'s doc for exactly
    /// which failure modes this can (and cannot) detect.
    pub license_fetch_incomplete: bool,
    /// The manifest's ref-probe passes (specs 086/087), summed by the caller into one
    /// [`deps_engine::probe::ProbeSummary`] for the run's single stderr note.
    pub probe_report: deps_core::lsp_helpers::ProbeReport,
    /// Dependencies whose OSV scan was skipped because their registry is unverified (#1917).
    pub osv_coverage: OsvCoverage,
    /// Directory-walk gaps encountered while locating the manifest's lock file.
    pub walk_gaps: deps_core::fs_probe::WalkGaps,
}

/// Classifies one already-routed manifest.
///
/// Parses it, resolves in-use/lockfile versions, fetches latest registry versions, runs an
/// OSV scan (when enabled and not offline), and calls the ecosystem's own
/// `generate_diagnostics` — then converts each returned [`Diagnostic`] into a
/// [`CheckFinding`].
///
/// Every verdict decision (outdated/yanked/vulnerable/unsatisfiable/deprecated/license) is
/// made by [`deps_engine::classify`] or by `generate_diagnostics` itself; this function only
/// assembles their inputs and converts their output (spec 062 FR-005).
///
/// # Errors
///
/// Returns [`CheckError::InvalidPath`] if `manifest_path` cannot be represented as a file
/// URI, or [`CheckError::Parse`] if `content` fails to parse as this ecosystem's manifest
/// format.
pub async fn check_manifest(
    ecosystem: &Arc<dyn Ecosystem>,
    manifest_path: &Path,
    display_path: &Path,
    content: &str,
    ctx: &CheckContext,
) -> Result<ManifestCheckResult, CheckError> {
    let classified = classify_manifest(
        crate::analyze::ManifestLocation::File(manifest_path),
        ecosystem,
        display_path,
        content,
        ctx,
    )
    .await?;
    Ok(classified.result)
}

/// A classified manifest with the analysis it came from.
struct Classified {
    analysis: crate::analyze::ManifestAnalysis,
    result: ManifestCheckResult,
    /// For each of `result.findings`, the index of the dependency it is about.
    attributed: Vec<Option<usize>>,
}

async fn classify_manifest(
    location: crate::analyze::ManifestLocation<'_>,
    ecosystem: &Arc<dyn Ecosystem>,
    display_path: &Path,
    content: &str,
    ctx: &CheckContext,
) -> Result<Classified, CheckError> {
    let analyzed = crate::analyze::analyze_manifest_at(
        location,
        ecosystem,
        content,
        ctx,
        crate::analyze::AnalysisScope::all(),
    )
    .await?;
    let analysis = analyzed.analysis;
    let walk_gaps = analyzed.walk_gaps;
    let formatter = ecosystem.formatter();
    let lock = if OsvCoverage::needs_lock_presence(analysis.vulnerabilities.as_ref()) {
        analyzed.lock_presence
    } else {
        LockPresence::Absent
    };

    let severities = ctx.policy.diagnostics.to_severities();
    let suppression = ctx.policy.diagnostics.effective_suppression();
    let diagnostics = analysis
        .parse_result
        .generate_diagnostics(
            analysis
                .version_data()
                .with_suppression(&suppression)
                .with_advisory_exemptions(&ctx.advisory_exemptions),
            &analysis.uri,
            ctx.policy.freshness.to_freshness(),
            severities,
        )
        .await;

    let dep_index = DependencyIndex::build(analysis.parse_result.as_ref());
    let advisory_facts = advisory_index(analysis.vulnerabilities.as_ref());
    // Same per-occurrence key `vulnerabilities` was built under, so a shared advisory id
    // across two dependencies can never resolve to the wrong one's severity (issue #1077 review #4).
    let vuln_keys = analysis.parse_result.vulnerability_keys(
        &analysis.resolved_versions,
        Some(&analysis.resolved_version_candidates),
    );
    let unlocked = unlocked_keys(analysis.parse_result.as_ref(), &vuln_keys);
    let mut osv_coverage =
        OsvCoverage::from_vulnerabilities(analysis.vulnerabilities.as_ref(), lock, &unlocked);
    if analysis.vulnerabilities.is_some()
        && let Some(truncation) = analysis.parse_result.dependency_truncation()
    {
        osv_coverage.add_truncated(truncation.omitted());
    }
    // Every rejection reason counts: whatever the cause, the declared dependency was not scanned.
    let osv_coverage =
        osv_coverage.with_invalid_declarations(&analysis.parse_result.invalid_declarations());
    let dependencies = analysis.parse_result.dependencies();
    let (findings, attributed): (Vec<_>, Vec<_>) = diagnostics
        .into_iter()
        .map(|diagnostic| {
            let attributed = dep_index.lookup(&diagnostic).and_then(|found| {
                dependencies
                    .iter()
                    .position(|dep| std::ptr::addr_eq(*dep, found))
            });
            let finding = to_finding(
                analysis.ecosystem_id,
                display_path,
                &dep_index,
                formatter,
                diagnostic,
                &advisory_facts,
                &vuln_keys,
                &analysis.cached_versions,
            );
            (finding, attributed)
        })
        .unzip();
    drop(dependencies);
    let result = ManifestCheckResult {
        findings,
        registry_unreachable: analysis.registry_unreachable,
        license_fetch_incomplete: analysis.license_fetch_incomplete,
        probe_report: analysis.probe_report,
        osv_coverage,
        walk_gaps,
    };
    Ok(Classified {
        analysis,
        result,
        attributed,
    })
}

/// Formats a [`deps_core::fs_probe::WalkGap`] for human stderr warnings with sanitized paths.
#[must_use]
pub fn format_walk_gap(gap: &deps_core::fs_probe::WalkGap) -> String {
    use deps_core::fs_probe::WalkGap;

    let clean = |path: &Path| crate::sanitize::sanitize_path_for_display(path);
    match gap {
        WalkGap::Unreadable { dir, kind } => {
            format!(
                "could not read lock directory {}: {kind}",
                clean(dir).display()
            )
        }
        WalkGap::Truncated { dir } => {
            format!(
                "lock directory {} exceeded the scan entry cap; some lock files may be missed",
                clean(dir).display()
            )
        }
        WalkGap::Symlink { path } => {
            format!(
                "lock directory symlink {} was not followed",
                clean(path).display()
            )
        }
        WalkGap::Budget { dir } => {
            format!("lock directory walk stopped at {}", clean(dir).display())
        }
    }
}

/// The coverage gap the scan of `key` left, if any.
pub(crate) fn outcome_gap(
    outcome: &ScanOutcome,
    key: &VulnKey,
    lock: LockPresence,
    unlocked: &HashSet<VulnKey>,
) -> Option<CoverageGap> {
    match outcome {
        ScanOutcome::Skipped(reason) => reason.coverage_gap(if unlocked.contains(key) {
            LockPresence::Absent
        } else {
            lock
        }),
        ScanOutcome::Vulnerable(found)
            if matches!(found.advisories.overflow(), Some(AdvisoryCount::AtLeast(_))) =>
        {
            Some(
                found
                    .advisories
                    .unanswered()
                    .and_then(|reason| reason.coverage_gap(lock))
                    .unwrap_or(CoverageGap::LockAlternativesUnchecked),
            )
        }
        ScanOutcome::Vulnerable(_) | ScanOutcome::Clean => None,
    }
}

/// Scan keys whose every occurrence is declared where no lock file lists it (an npm peer
/// dependency), so a missing concrete version there is not a coverage gap. A key shared with a
/// lockable occurrence is not exempt.
pub(crate) fn unlocked_keys(
    parse_result: &dyn ParsedManifest,
    vuln_keys: &VulnKeys,
) -> HashSet<VulnKey> {
    let mut all_unlocked: HashMap<VulnKey, bool> = HashMap::new();
    parse_result.for_each_formatted_dependency(&mut |bound| {
        let key =
            deps_core::osv::vuln_key_for(bound.dependency(), Some(vuln_keys), bound.formatter());
        let unlocked = bound.lock_resolution() == LockResolution::NotLocked;
        all_unlocked
            .entry(key)
            .and_modify(|all| *all &= unlocked)
            .or_insert(unlocked);
    });
    all_unlocked
        .into_iter()
        .filter_map(|(key, unlocked)| unlocked.then_some(key))
        .collect()
}

/// Indexes every dependency occurrence by its name range and (separately) its version
/// range, so a diagnostic anchored at either can be traced back to the declaration that
/// produced it (see [`to_finding`]).
///
/// Two separate maps (M6, spec 062 review) rather than one shared `HashMap<Range, _>`: a
/// single map risks one dependency's name-range entry silently overwriting a *different*
/// dependency's version-range entry if the two ranges ever coincide, misattributing
/// `dependency_name`. Keeping the two lookups apart makes that impossible regardless of
/// range values, not just unlikely in practice.
struct DependencyIndex<'a> {
    by_name_range: HashMap<Range, Vec<&'a dyn Dependency>>,
    by_version_range: HashMap<Range, Vec<&'a dyn Dependency>>,
}

impl<'a> DependencyIndex<'a> {
    fn build(parse_result: &'a dyn deps_core::ParseResult) -> Self {
        let mut by_name_range: HashMap<_, Vec<_>> = HashMap::new();
        let mut by_version_range: HashMap<_, Vec<_>> = HashMap::new();
        for dep in parse_result.dependencies() {
            if dep.name_span() != deps_core::NameSpan::Synthetic {
                by_name_range.entry(dep.name_range()).or_default().push(dep);
            }
            if let Some(version_range) = dep.version_range() {
                by_version_range.entry(version_range).or_default().push(dep);
            }
        }
        Self {
            by_name_range,
            by_version_range,
        }
    }

    /// The dependency `diagnostic` is about: its subject when it names one, otherwise the
    /// declaration at its range (name ranges first, then version ranges). A range shared by
    /// different packages identifies none of them.
    fn lookup(&self, diagnostic: &Diagnostic) -> Option<&'a dyn Dependency> {
        if let Some(subject) = diagnostic.subject() {
            return self
                .by_name_range
                .get(&subject.name_range())?
                .iter()
                .copied()
                .find(|dep| subject.matches(*dep));
        }
        let candidates = self
            .by_name_range
            .get(&diagnostic.range)
            .or_else(|| self.by_version_range.get(&diagnostic.range))?;
        let (last, rest) = candidates.split_last()?;
        rest.iter()
            .all(|dep| dep.name() == last.name())
            .then_some(*last)
    }
}

/// Indexes every advisory this manifest's OSV scan fetched, keyed by (the [`VulnerabilityMap`]
/// key identifying the specific dependency occurrence, advisory id) rather than by advisory id
/// alone (issue #1077 review #4), so [`to_finding`] can attach a [`CheckFinding::advisory`]
/// without re-deriving a grade from the coarser [`Severity`] a `Diagnostic` carries.
///
/// A bare `HashMap<String, VulnSeverity>` keyed only by advisory id would let one dependency's
/// severity silently overwrite another's (unspecified `HashMap` iteration order) whenever two
/// dependencies in this manifest shared an advisory id — OSV can legitimately report one id
/// against several different packages in the same record. [`to_finding`] looks its own
/// dependency occurrence's key up via [`deps_core::osv::vulnerability_keys`] — the same
/// function `vulnerabilities` itself was keyed under — so this can never drift out of sync
/// with how the scan actually mapped occurrences to results.
///
/// `None` `vulnerabilities` (scan disabled, or offline) yields an empty index, same as a
/// (key, id) pair this index has no entry for — both resolve to `CheckFinding::advisory: None`.
fn advisory_index(
    vulnerabilities: Option<&VulnerabilityMap>,
) -> HashMap<(deps_core::osv::VulnKey, OsvId), AdvisoryFacts> {
    let mut index = HashMap::new();
    let Some(vulnerabilities) = vulnerabilities else {
        return index;
    };
    for (dependency_key, outcome) in vulnerabilities {
        if let ScanOutcome::Vulnerable(dv) = outcome {
            for advisory in dv.advisories.items() {
                index.insert(
                    (dependency_key.clone(), advisory.id().clone()),
                    AdvisoryFacts {
                        severity: advisory.severity,
                        text: deps_core::lsp_helpers::advisory_text(advisory),
                    },
                );
            }
        }
    }
    index
}

/// Converts one `generate_diagnostics` [`Diagnostic`] into a [`CheckFinding`], classifying
/// its [`Category`] (see [`classify`]) and, when its range matches a manifest occurrence
/// (from [`DependencyIndex`]), its `dependency_name`/`requirement`. `advisory_facts` and
/// `vuln_keys` together resolve [`CheckFinding::advisory`] — see [`advisory_index`].
#[expect(
    clippy::too_many_arguments,
    reason = "internal (non-pub) call-site-controlled classification/attribution inputs; \
              grouping into a struct would only move, not reduce, the single production \
              call site's churn"
)]
fn to_finding(
    ecosystem: EcosystemId,
    display_path: &Path,
    dep_index: &DependencyIndex<'_>,
    formatter: &dyn deps_core::lsp_helpers::EcosystemFormatter,
    diagnostic: Diagnostic,
    advisory_facts: &HashMap<(deps_core::osv::VulnKey, OsvId), AdvisoryFacts>,
    vuln_keys: &VulnKeys,
    cached_versions: &deps_core::CachedVersionsMap,
) -> CheckFinding {
    let dep = dep_index.lookup(&diagnostic);
    let advisory_url = diagnostic
        .code_description
        .as_ref()
        .map(|code_description| code_description.href.as_str().to_string());
    let facts = if let DiagnosticKind::Advisory(id) = diagnostic.kind() {
        dep.and_then(|dep| {
            // Deliberately narrower than resolve_scan_outcome: None on synthetic ranges, no further fallback.
            if dep.name_span() == deps_core::NameSpan::Synthetic {
                return None;
            }
            let dependency_key = deps_core::osv::vuln_key_for(dep, Some(vuln_keys), formatter);
            advisory_facts.get(&(dependency_key, id.clone()))
        })
    } else {
        None
    };
    let advisory = facts.cloned();
    // Spec 074 FR-005: attribute an `Outdated` finding to an active GOSSIP cooldown when it
    // is the sole reason a newer version was excluded from being "latest" — matched by the
    // occurrence's own normalized `PackageKey`, never `CheckFinding::dependency_name`
    // (already redacted by this point, and not guaranteed to equal `cached_versions`'s key). No `deps-core` change: this only reads the additive
    // `PackageVersions::gossip_excluded_version` field `deps-engine`'s fetch already set.
    let mut message = diagnostic.message().to_string();
    if classify(diagnostic.kind()) == Category::Outdated
        && let Some(dep) = dep
        && deps_core::lsp_helpers::cached_package_versions(cached_versions, dep, formatter)
            .is_some_and(|versions| {
                versions
                    .for_declaration(dep.version_requirement(), formatter)
                    .gossip_excluded_version
                    .is_some()
            })
    {
        message.push_str(
            " (a newer version was excluded from this pick by an active GOSSIP cooldown finding)",
        );
    }
    CheckFinding {
        ecosystem,
        manifest_path: crate::sanitize::sanitize_path_for_display(display_path),
        dependency_name: dep.map(|d| redact_name_for_diagnostic(d.name())),
        requirement: dep
            .and_then(Dependency::version_requirement)
            .map(redact_requirement_for_diagnostic),
        kind: diagnostic.kind().clone(),
        advisory_url,
        advisory,
        severity: diagnostic.severity.unwrap_or(Severity::Warning),
        range: diagnostic.range,
        message,
    }
}

/// Classifies a diagnostic's [`DiagnosticKind`] into a `--fail-on` [`Category`].
///
/// Every kind is listed with no wildcard arm, so adding a [`DiagnosticKind`] variant fails to
/// compile here until its category is decided (#1784).
/// [`DiagnosticKind::Typosquat`] maps to [`Category::Other`]: there is no dedicated
/// category, and `Other` is the documented bucket for a finding that matches none.
/// [`DiagnosticKind::FlaggedLatest`], [`DiagnosticKind::UnverifiedLatest`],
/// [`DiagnosticKind::UnlockedAction`], [`DiagnosticKind::UnresolvedGitlabHost`] and [`DiagnosticKind::Notice`] are likewise `Other`;
/// so is [`DiagnosticKind::DuplicateDefaultCatalog`] (a `pnpm-workspace.yaml` defining the
/// default catalog twice), which is therefore outside the default `--fail-on` set and gated only
/// by `--fail-on other`. The "+N more advisories" overflow line is still a
/// [`Category::Vulnerable`] finding.
const fn classify(kind: &DiagnosticKind) -> Category {
    match kind {
        DiagnosticKind::Outdated => Category::Outdated,
        DiagnosticKind::Yanked => Category::Yanked,
        DiagnosticKind::Advisory(_) | DiagnosticKind::AdvisoryOverflow => Category::Vulnerable,
        DiagnosticKind::Unsatisfiable => Category::Unsatisfiable,
        DiagnosticKind::LicensePolicy => Category::License,
        DiagnosticKind::Deprecated => Category::Deprecated,
        DiagnosticKind::Quarantined => Category::Quarantined,
        DiagnosticKind::MutableRefPin(_) => Category::MutableRefPin,
        DiagnosticKind::ShaCommentMismatch => Category::ShaCommentMismatch,
        DiagnosticKind::UnknownRef => Category::UnknownRef,
        DiagnosticKind::FlaggedLatest
        | DiagnosticKind::UnverifiedLatest
        | DiagnosticKind::Typosquat
        | DiagnosticKind::AdvisoryExempted
        | DiagnosticKind::UnresolvedGitlabHost
        | DiagnosticKind::UnlockedAction
        | DiagnosticKind::MovedLockedTag
        | DiagnosticKind::DuplicateDefaultCatalog
        | DiagnosticKind::Notice => Category::Other,
    }
}

/// Builds a file URI from a filesystem path, without any path-existence check. Returns
/// `None` when `path` cannot be represented as a file URI at all — `Url::from_file_path`
/// requires an absolute path (this function already joins a relative one onto the current
/// directory first) and, on Windows, a disk (`C:`) or UNC (`\\`) prefix; UNC paths
/// themselves are supported, just not any other Windows path prefix shape. The caller
/// surfaces a `None` here as [`CheckError::InvalidPath`] rather than fabricating a
/// synthetic, unusable URI.
pub(crate) fn path_to_uri(path: &Path) -> Option<url::Url> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    url::Url::from_file_path(&absolute).ok()
}

/// A representative [`DiagnosticKind`] for `category`, for tests that build a [`CheckFinding`]
/// from a category alone.
#[cfg(test)]
pub(crate) fn kind_for(category: Category) -> DiagnosticKind {
    use deps_core::diagnostic::GitTagsPlatform;

    match category {
        Category::Outdated => DiagnosticKind::Outdated,
        Category::Yanked => DiagnosticKind::Yanked,
        Category::Vulnerable => DiagnosticKind::AdvisoryOverflow,
        Category::Unsatisfiable => DiagnosticKind::Unsatisfiable,
        Category::MutableRefPin => DiagnosticKind::MutableRefPin(GitTagsPlatform::GithubActions),
        Category::ShaCommentMismatch => DiagnosticKind::ShaCommentMismatch,
        Category::UnknownRef => DiagnosticKind::UnknownRef,
        Category::License => DiagnosticKind::LicensePolicy,
        Category::Deprecated => DiagnosticKind::Deprecated,
        Category::Quarantined => DiagnosticKind::Quarantined,
        Category::Other => DiagnosticKind::Notice,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::{NormalizedName, PackageName};

    fn finding(category: Category) -> CheckFinding {
        CheckFinding {
            ecosystem: EcosystemId::Cargo,
            manifest_path: PathBuf::from("Cargo.toml"),
            dependency_name: Some("serde".to_string()),
            requirement: Some("1.0".to_string()),
            kind: kind_for(category),
            advisory_url: None,
            advisory: None,
            severity: Severity::Warning,
            range: Range::default(),
            message: "test".to_string(),
        }
    }

    #[test]
    fn test_category_as_str_matches_fr009_tokens() {
        assert_eq!(Category::Outdated.as_str(), "outdated");
        assert_eq!(Category::Yanked.as_str(), "yanked");
        assert_eq!(Category::Vulnerable.as_str(), "vulnerable");
        assert_eq!(Category::Unsatisfiable.as_str(), "unsatisfiable");
        assert_eq!(Category::MutableRefPin.as_str(), "mutable-ref");
        assert_eq!(
            Category::ShaCommentMismatch.as_str(),
            "sha-comment-mismatch"
        );
        assert_eq!(Category::UnknownRef.as_str(), "unknown-ref");
        assert_eq!(Category::License.as_str(), "license");
        assert_eq!(Category::Deprecated.as_str(), "deprecated");
        assert_eq!(Category::Quarantined.as_str(), "quarantined");
        assert_eq!(Category::Other.as_str(), "other");
    }

    /// #1626: `Serialize` must emit the same tokens as [`Category::as_str`], byte-identical
    /// (quoted JSON strings), for every variant — including `MutableRefPin`'s explicit rename.
    #[test]
    fn test_category_serialize_matches_as_str_tokens() {
        for category in [
            Category::Outdated,
            Category::Yanked,
            Category::Vulnerable,
            Category::Unsatisfiable,
            Category::MutableRefPin,
            Category::ShaCommentMismatch,
            Category::UnknownRef,
            Category::License,
            Category::Deprecated,
            Category::Quarantined,
            Category::Other,
        ] {
            let json = serde_json::to_string(&category).expect("Category must serialize");
            assert_eq!(json, format!("\"{}\"", category.as_str()));
            let parsed: Category = serde_json::from_str(&json).expect("must round-trip");
            assert_eq!(parsed, category);
        }
    }

    /// #1626 tester gap 1: an unrecognized `category` token must be a hard deserialize error
    /// (the `unknown_variant` arm of `Category`'s manual `Deserialize` impl above), not
    /// silently accepted or defaulted to [`Category::Other`].
    #[test]
    fn test_category_deserialize_rejects_unknown_token() {
        let result: Result<Category, _> = serde_json::from_str("\"not-a-real-category\"");
        assert!(result.is_err());
    }

    #[test]
    fn test_fail_on_policy_default_categories() {
        let policy = FailOnPolicy::default_categories();
        assert!(policy.matches(&[finding(Category::Vulnerable)]));
        assert!(policy.matches(&[finding(Category::Yanked)]));
        assert!(policy.matches(&[finding(Category::Unsatisfiable)]));
        assert!(policy.matches(&[finding(Category::Quarantined)]));
        assert!(!policy.matches(&[finding(Category::Outdated)]));
        assert!(!policy.matches(&[finding(Category::License)]));
        assert!(!policy.matches(&[finding(Category::Deprecated)]));
        assert!(!policy.matches(&[finding(Category::MutableRefPin)]));
        assert!(!policy.matches(&[finding(Category::ShaCommentMismatch)]));
        assert!(!policy.matches(&[finding(Category::UnknownRef)]));
        assert!(!policy.matches(&[finding(Category::Other)]));
    }

    #[test]
    fn test_fail_on_policy_unknown_ref_matches_only_unknown_ref() {
        let policy = FailOnPolicy::new(vec![Category::UnknownRef]);
        let mut hint = finding(Category::UnknownRef);
        hint.severity = Severity::Hint;
        assert!(policy.matches(&[hint]));
        assert!(!policy.matches(&[finding(Category::Vulnerable)]));
    }

    #[test]
    fn test_fail_on_policy_sha_comment_mismatch_is_severity_agnostic() {
        let policy = FailOnPolicy::new(vec![Category::ShaCommentMismatch]);
        let mut hint = finding(Category::ShaCommentMismatch);
        hint.severity = Severity::Hint;
        assert!(policy.matches(&[hint]));
        assert!(!policy.matches(&[finding(Category::Other)]));
    }

    #[test]
    fn test_fail_on_policy_other_category_matches_only_other() {
        let policy = FailOnPolicy::new(vec![Category::Other]);
        assert!(policy.matches(&[finding(Category::Other)]));
        assert!(!policy.matches(&[finding(Category::Vulnerable)]));
    }

    #[test]
    fn test_fail_on_policy_custom_categories() {
        let policy = FailOnPolicy::new(vec![Category::License]);
        assert!(policy.matches(&[finding(Category::License)]));
        assert!(!policy.matches(&[finding(Category::Vulnerable)]));
    }

    #[test]
    fn test_fail_on_policy_empty_findings_never_matches() {
        assert!(!FailOnPolicy::default_categories().matches(&[]));
    }

    #[test]
    fn test_check_report_summary_counts_per_category() {
        let report = CheckReport {
            findings: vec![
                finding(Category::Outdated),
                finding(Category::Outdated),
                finding(Category::Vulnerable),
            ],
        };
        let summary = report.summary();
        assert_eq!(summary.get(&Category::Outdated), Some(&2));
        assert_eq!(summary.get(&Category::Vulnerable), Some(&1));
        assert_eq!(summary.get(&Category::License), None);
    }

    #[test]
    fn test_check_report_summary_empty_for_no_findings() {
        let report = CheckReport::default();
        assert!(report.summary().is_empty());
    }

    const STUB_FORMATTER: deps_core::test_util::StubFormatter =
        deps_core::test_util::StubFormatter::new().with_package_url_prefix("");

    fn diagnostic_with(kind: DiagnosticKind, message: &str) -> Diagnostic {
        Diagnostic::new(kind, Range::default(), message).with_severity(Severity::Warning)
    }

    fn advisory_kind(id: &str) -> DiagnosticKind {
        DiagnosticKind::Advisory(deps_core::test_util::osv_id(id))
    }

    /// Pins every [`DiagnosticKind`] to its category. Adding a variant fails to compile here
    /// (via [`classify`]'s own exhaustive match) and needs a row below.
    #[test]
    fn test_classify_maps_every_kind() {
        use deps_core::diagnostic::GitTagsPlatform;

        let cases = [
            (DiagnosticKind::Outdated, Category::Outdated),
            (DiagnosticKind::FlaggedLatest, Category::Other),
            (DiagnosticKind::UnverifiedLatest, Category::Other),
            (DiagnosticKind::Yanked, Category::Yanked),
            (advisory_kind("RUSTSEC-2024-0001"), Category::Vulnerable),
            (DiagnosticKind::AdvisoryOverflow, Category::Vulnerable),
            (DiagnosticKind::Unsatisfiable, Category::Unsatisfiable),
            (DiagnosticKind::LicensePolicy, Category::License),
            (DiagnosticKind::Deprecated, Category::Deprecated),
            (DiagnosticKind::Quarantined, Category::Quarantined),
            (DiagnosticKind::Typosquat, Category::Other),
            (
                DiagnosticKind::MutableRefPin(GitTagsPlatform::GithubActions),
                Category::MutableRefPin,
            ),
            (
                DiagnosticKind::MutableRefPin(GitTagsPlatform::GitlabCi),
                Category::MutableRefPin,
            ),
            (
                DiagnosticKind::ShaCommentMismatch,
                Category::ShaCommentMismatch,
            ),
            (DiagnosticKind::UnknownRef, Category::UnknownRef),
            (
                DiagnosticKind::MutableRefPin(GitTagsPlatform::PreCommit),
                Category::MutableRefPin,
            ),
            (DiagnosticKind::AdvisoryExempted, Category::Other),
            (DiagnosticKind::MovedLockedTag, Category::Other),
            (DiagnosticKind::UnresolvedGitlabHost, Category::Other),
            (DiagnosticKind::DuplicateDefaultCatalog, Category::Other),
            (DiagnosticKind::Notice, Category::Other),
        ];
        for (kind, expected) in cases {
            assert_eq!(classify(&kind), expected, "{kind:?}");
        }
    }

    /// M1 (#1784 plan): there is no dedicated typosquat category, so it files under `Other`.
    #[test]
    fn test_classify_typosquat_is_other() {
        assert_eq!(classify(&DiagnosticKind::Typosquat), Category::Other);
    }

    /// Regression test for M1 (spec 062 review): the trailing "+N more advisories" overflow
    /// summary carries no code but is still a vulnerability finding, not `Other`.
    #[test]
    fn test_classify_advisory_overflow_summary_is_vulnerable() {
        assert_eq!(
            classify(&DiagnosticKind::AdvisoryOverflow),
            Category::Vulnerable
        );
    }

    /// Regression test for C3 (spec 062 review): GitLab CI's `unresolved-gitlab-host` notice
    /// is informational (INFORMATION severity, never a vulnerability).
    #[test]
    fn test_classify_gitlab_unresolved_host_is_other_not_vulnerable() {
        assert_eq!(
            classify(&DiagnosticKind::UnresolvedGitlabHost),
            Category::Other
        );
    }

    /// The finding's category and code both derive from its kind and can never disagree.
    #[test]
    fn test_check_finding_category_and_code_derive_from_kind() {
        let mut f = finding(Category::Outdated);
        f.kind = advisory_kind("RUSTSEC-2024-0001");
        assert_eq!(f.category(), Category::Vulnerable);
        assert_eq!(f.code(), Some("RUSTSEC-2024-0001"));
        f.kind = DiagnosticKind::Outdated;
        assert_eq!(f.category(), Category::Outdated);
        assert_eq!(f.code(), None);
    }

    /// A single-dependency parse result whose one dependency ("dep-0") sits at
    /// `Range::default()` (`deps_core::test_util::StubDependency::name_range` always
    /// returns it) — matching `diagnostic_with`'s own hardcoded `range: Range::default()`
    /// (both the same `deps_core::position::Range` `DependencyIndex` is keyed on), so
    /// `DependencyIndex::lookup` resolves it for tests that need a real, non-`None`
    /// dependency occurrence.
    fn dep_index_with_one_dependency() -> Box<dyn deps_core::ParsedManifest> {
        deps_core::test_util::stub_document(deps_core::test_util::stub_parse_result(1))
    }

    fn empty_dep_index() -> Box<dyn deps_core::ParseResult> {
        deps_core::test_util::stub_parse_result_with_dependencies(0)
    }

    /// A single-dependency [`deps_core::Dependency`]/[`deps_core::ParseResult`] fixture whose
    /// name (and, for the #1258/#1300 requirement-redaction tests, requirement) is
    /// caller-controlled — unlike [`dep_index_with_one_dependency`]'s fixed `dep-0`, needed
    /// to exercise `to_finding`'s `dependency_name`/`requirement` redaction (#1242, #1246,
    /// #1258, #1300) with attacker-controlled manifest values.
    struct NamedFixtureDep {
        name: PackageName,
        requirement: Option<deps_core::VersionReq>,
    }

    impl deps_core::Dependency for NamedFixtureDep {
        fn name(&self) -> &PackageName {
            &self.name
        }
        fn name_range(&self) -> Range {
            Range::default()
        }
        fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
            self.requirement.as_ref()
        }
        fn version_range(&self) -> Option<Range> {
            None
        }
        fn source(&self) -> deps_core::parser::DependencySource {
            deps_core::parser::DependencySource::Registry
        }
    }

    struct NamedFixtureParseResult {
        dep: NamedFixtureDep,
        uri: url::Url,
    }

    impl deps_core::ParseResult for NamedFixtureParseResult {
        fn dependencies(&self) -> Vec<&dyn deps_core::Dependency> {
            vec![&self.dep]
        }
        fn workspace_root(&self) -> Option<&Path> {
            None
        }
        fn uri(&self) -> &url::Url {
            &self.uri
        }
    }

    fn dep_index_with_named_dependency(name: &str) -> Box<dyn deps_core::ParseResult> {
        Box::new(NamedFixtureParseResult {
            dep: NamedFixtureDep {
                name: PackageName::new(name),
                requirement: None,
            },
            uri: "file:///project/manifest.toml".parse().expect("valid URI"),
        })
    }

    /// Like [`dep_index_with_named_dependency`], but also setting the dependency's
    /// requirement — needed by the #1258/#1300 requirement-redaction regression tests.
    fn dep_index_with_named_dependency_and_requirement(
        name: &str,
        requirement: &str,
    ) -> Box<dyn deps_core::ParseResult> {
        Box::new(NamedFixtureParseResult {
            dep: NamedFixtureDep {
                name: PackageName::new(name),
                requirement: Some(deps_core::VersionReq::new(requirement)),
            },
            uri: "file:///project/manifest.toml".parse().expect("valid URI"),
        })
    }

    /// #2522: dependencies sharing one range never get each other's name.
    #[test]
    fn findings_of_dependencies_sharing_a_range_keep_their_own_names() {
        struct SharedRange(Vec<NamedFixtureDep>, url::Url);

        impl deps_core::ParseResult for SharedRange {
            fn dependencies(&self) -> Vec<&dyn deps_core::Dependency> {
                self.0.iter().map(|dep| dep as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.1
            }
        }

        let named = |name: &str| NamedFixtureDep {
            name: PackageName::new(name),
            requirement: None,
        };
        let parse_result = SharedRange(
            vec![named("Serilog"), named("Newtonsoft.Json")],
            "file:///project/app.csproj".parse().expect("valid URI"),
        );
        let dep_index = DependencyIndex::build(&parse_result);
        let name_of = |diagnostic: &Diagnostic| {
            dep_index
                .lookup(diagnostic)
                .map(|dep| dep.name().as_str().to_owned())
        };
        let anonymous = diagnostic_with(DiagnosticKind::Unsatisfiable, "no match");

        for dep in &parse_result.0 {
            assert_eq!(
                name_of(&anonymous.clone().with_subject(dep)).as_deref(),
                Some(dep.name.as_str())
            );
        }
        assert_eq!(name_of(&anonymous), None);
    }

    /// Regression test (issue #1077 tester must-fix #2): every other SARIF test hand-builds a
    /// `CheckFinding` with `code` pre-set, bypassing the real `Diagnostic.code ->
    /// CheckFinding.code` extraction this covers.
    #[test]
    fn test_to_finding_extracts_string_code_from_diagnostic() {
        let parse_result = empty_dep_index();
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic = diagnostic_with(advisory_kind("RUSTSEC-2024-0001"), "advisory summary");
        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );
        assert_eq!(finding.code(), Some("RUSTSEC-2024-0001"));
    }

    #[test]
    fn test_to_finding_code_is_none_without_a_diagnostic_code() {
        let parse_result = empty_dep_index();
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic =
            diagnostic_with(DiagnosticKind::Outdated, "Newer version available: 2.0.0");
        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );
        assert!(finding.code().is_none());
    }

    /// Spec 074 FR-005: an `Outdated` finding whose dependency has a
    /// `gossip_excluded_version` in `cached_versions` is attributed to GOSSIP in its message.
    #[test]
    fn test_to_finding_attributes_outdated_to_gossip_when_excluded() {
        let parse_result = dep_index_with_named_dependency("serde");
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic =
            diagnostic_with(DiagnosticKind::Outdated, "Newer version available: 1.0.0");
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            deps_core::lsp_helpers::PackageVersions::latest_only("1.0.0")
                .with_gossip_excluded_version(deps_core::ConcreteVersion::new("2.0.0")),
        );
        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &cached_versions,
        );
        assert_eq!(finding.category(), Category::Outdated);
        assert!(
            finding.message.contains("GOSSIP"),
            "message must attribute the exclusion to GOSSIP: {:?}",
            finding.message
        );
    }

    /// The same dependency with no `gossip_excluded_version` set must not gain the
    /// attribution suffix.
    #[test]
    fn test_to_finding_does_not_attribute_when_no_gossip_exclusion() {
        let parse_result = dep_index_with_named_dependency("serde");
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic =
            diagnostic_with(DiagnosticKind::Outdated, "Newer version available: 1.0.0");
        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            deps_core::lsp_helpers::PackageVersions::latest_only("1.0.0"),
        );
        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &cached_versions,
        );
        assert_eq!(finding.category(), Category::Outdated);
        assert!(!finding.message.contains("GOSSIP"));
    }

    /// #2721: a version GOSSIP excluded belongs to one build, so only a declaration of that
    /// build is told about it.
    #[cfg(feature = "maven")]
    #[test]
    fn test_to_finding_attributes_gossip_only_to_the_excluded_build() {
        let cached_versions = HashMap::from([(
            NormalizedName::for_test("com.google.guava:guava"),
            deps_core::lsp_helpers::PackageVersions::new(
                "33.8.0-jre".into(),
                ["33.8.0-jre", "33.8.0-android"]
                    .map(deps_core::ConcreteVersion::new)
                    .into(),
            )
            .with_gossip_excluded_version(deps_core::ConcreteVersion::new("33.9.0-jre")),
        )]);
        for (declared, attributed) in [("31.1-jre", true), ("31.1-android", false)] {
            let parse_result =
                dep_index_with_named_dependency_and_requirement("com.google.guava:guava", declared);
            let finding = to_finding(
                EcosystemId::Maven,
                Path::new("pom.xml"),
                &DependencyIndex::build(parse_result.as_ref()),
                &deps_engine::setup::MavenFormatter,
                diagnostic_with(DiagnosticKind::Outdated, "Newer version available"),
                &HashMap::new(),
                &VulnKeys::default(),
                &cached_versions,
            );
            assert_eq!(finding.message.contains("GOSSIP"), attributed, "{declared}");
        }
    }

    #[test]
    fn test_to_finding_extracts_advisory_url_from_code_description() {
        let parse_result = empty_dep_index();
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let href: url::Url = "https://osv.dev/vulnerability/RUSTSEC-2024-0001"
            .parse()
            .expect("valid URL");
        let diagnostic = diagnostic_with(advisory_kind("RUSTSEC-2024-0001"), "advisory summary")
            .with_code_description(deps_core::diagnostic::CodeDescription::new(href));
        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );
        assert_eq!(
            finding.advisory_url.as_deref(),
            Some("https://osv.dev/vulnerability/RUSTSEC-2024-0001")
        );
    }

    #[test]
    fn test_to_finding_advisory_url_is_none_without_code_description() {
        let parse_result = empty_dep_index();
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic = diagnostic_with(advisory_kind("RUSTSEC-2024-0001"), "advisory summary");
        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );
        assert!(finding.advisory_url.is_none());
    }

    /// #1242/#1246: `to_finding`'s `dependency_name` field is a second leak path,
    /// independent of the diagnostic's own `message` — the fix at `report.rs`'s
    /// `dependency_name` construction must redact it too.
    #[test]
    fn test_to_finding_redacts_credential_shaped_dependency_name() {
        let parse_result = dep_index_with_named_dependency(
            "https://svcacct:glpat-AAAABBBBCCCCDDDD@gitlab.corp/g/p",
        );
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic = diagnostic_with(DiagnosticKind::Notice, "Unknown package");

        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );

        let name = finding
            .dependency_name
            .expect("range matched the dependency");
        assert!(name.contains("***@"));
        assert!(!name.contains("glpat-AAAABBBBCCCCDDDD"));
    }

    /// #1242/#1246 (critic S3 follow-up): unlike a test that builds a [`CheckFinding`] by
    /// hand and assigns an already-redacted `dependency_name`, this drives the real
    /// `to_finding` -> [`crate::format::sarif::to_sarif`] pipeline end to end, so it actually
    /// fails if `to_finding`'s redaction at `dependency_name` construction is ever reverted —
    /// the SARIF fingerprint's percent-encoding otherwise preserves a credential verbatim
    /// (trivially reversible), and GitHub code scanning persists it in alert history beyond
    /// the manifest's own lifetime.
    #[test]
    fn test_to_sarif_fingerprint_never_carries_a_credential_through_to_finding() {
        let parse_result = dep_index_with_named_dependency(
            "https://svcacct:glpat-AAAABBBBCCCCDDDD@gitlab.corp/g/p",
        );
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic = diagnostic_with(DiagnosticKind::Notice, "Unknown package");

        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );

        let sarif = crate::format::sarif::to_sarif(&CheckReport {
            findings: vec![finding],
        });
        let fp = sarif.runs[0].results.as_ref().expect("one result")[0]
            .partial_fingerprints
            .as_ref()
            .expect("fingerprint set")
            .get("depsCli/v1")
            .expect("depsCli/v1 fingerprint key")
            .clone();

        assert!(
            !fp.contains("glpat-AAAABBBBCCCCDDDD"),
            "token leaked (raw or percent-encoded, since `-` is never percent-escaped): {fp}"
        );
        let decoded = urlencoding::decode(&fp).expect("fingerprint is valid percent-encoding");
        assert!(
            decoded.contains("***@gitlab.corp"),
            "expected the redacted '***@host' marker, got: {decoded}"
        );
    }

    /// Regression test for #1299: `to_finding`'s `manifest_path` construction must strip a
    /// raw ANSI escape byte and a bidi-override character before the finding is built, not
    /// leave that to each sink. Drives the real `to_finding` -> `format::table::render` /
    /// `format::json::to_document` pipelines end to end (mirrors
    /// `test_to_sarif_fingerprint_never_carries_a_credential_through_to_finding`'s rationale
    /// for #1242/#1246) so it actually fails if the sanitization at construction time is ever
    /// reverted, while asserting the legitimate `src`/`Cargo.toml` path segments still show
    /// up in both sinks.
    #[test]
    fn test_to_finding_sanitizes_manifest_path_ansi_and_bidi() {
        let malicious_path = Path::new("src/\u{202E}\x1Bsneaky/Cargo.toml");
        let parse_result = empty_dep_index();
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic =
            diagnostic_with(DiagnosticKind::Outdated, "Newer version available: 2.0.0");

        let finding = to_finding(
            EcosystemId::Cargo,
            malicious_path,
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );

        let sanitized = finding.manifest_path.to_string_lossy().into_owned();
        assert!(
            !sanitized.contains('\u{202E}'),
            "bidi override survived sanitization: {sanitized:?}"
        );
        assert!(
            !sanitized.contains('\x1B'),
            "raw ANSI escape byte survived sanitization: {sanitized:?}"
        );
        assert!(sanitized.contains("src"), "legitimate path info lost");
        assert!(
            sanitized.contains("Cargo.toml"),
            "legitimate path info lost"
        );

        let report = CheckReport {
            findings: vec![finding],
        };

        let table = crate::format::table::render(&report);
        assert!(
            !table.contains('\u{202E}'),
            "bidi override reached table output"
        );
        assert!(
            !table.contains('\x1B'),
            "raw ANSI escape byte reached table output"
        );

        let json = crate::format::json::to_document(&report);
        let manifest_path_json = &json.findings[0].manifest_path;
        assert!(
            !manifest_path_json.contains('\u{202E}'),
            "bidi override reached JSON output"
        );
        assert!(
            !manifest_path_json.contains('\x1B'),
            "raw ANSI escape byte reached JSON output"
        );
        assert!(manifest_path_json.contains("Cargo.toml"));
    }

    /// Regression test for #1258/#1300: `to_finding`'s `requirement` construction must redact
    /// a credential-shaped requirement string, mirroring
    /// `test_to_finding_redacts_credential_shaped_dependency_name`'s coverage of the sibling
    /// `dependency_name` field.
    #[test]
    fn test_to_finding_redacts_credential_shaped_requirement() {
        let parse_result = dep_index_with_named_dependency_and_requirement(
            "some-pkg",
            "https://svcacct:hunter2@gitlab.corp/g/p.git",
        );
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic =
            diagnostic_with(DiagnosticKind::Outdated, "Newer version available: 2.0.0");

        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );

        let requirement = finding.requirement.expect("range matched the dependency");
        assert!(requirement.contains("***@"));
        assert!(!requirement.contains("hunter2"));
    }

    /// Regression test for #1258: the requirement's own leak class (raw ANSI escape / bidi
    /// override in `requirement`, reaching `format::json::to_document` — `requirement` has no
    /// table or SARIF sink) must come out sanitized. Mirrors
    /// `test_to_finding_sanitizes_manifest_path_ansi_and_bidi`'s payload and rationale for
    /// the sibling `manifest_path` field. Supersedes #1301's near-identical
    /// `test_json_output_never_carries_raw_bidi_or_ansi_through_requirement` /
    /// `test_to_finding_sanitizes_bidi_and_ansi_in_requirement` (dropped at the #1299/#1300
    /// rebase to avoid shipping two tests for the same regression): this one additionally
    /// targets the exact `requirement` field rather than the whole serialized JSON blob, and
    /// asserts the legitimate `^1.0` prefix survives, not just that the bad chars are gone.
    #[test]
    fn test_to_finding_sanitizes_ansi_and_bidi_in_requirement_json_sink() {
        let parse_result =
            dep_index_with_named_dependency_and_requirement("some-pkg", "^1.0\u{202E}\x1B[31m");
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic =
            diagnostic_with(DiagnosticKind::Outdated, "Newer version available: 2.0.0");

        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &VulnKeys::default(),
            &HashMap::new(),
        );

        let report = CheckReport {
            findings: vec![finding],
        };
        let json = crate::format::json::to_document(&report);
        let requirement_json = json.findings[0]
            .requirement
            .as_deref()
            .expect("range matched the dependency");

        assert!(
            !requirement_json.contains('\u{202E}'),
            "bidi override reached JSON output"
        );
        assert!(
            !requirement_json.contains('\x1B'),
            "raw ANSI escape byte reached JSON output"
        );
        assert!(
            requirement_json.starts_with("^1.0"),
            "legitimate requirement info lost"
        );
    }

    #[test]
    fn test_to_finding_resolves_advisory_severity_from_index() {
        let parse_result = dep_index_with_one_dependency();
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic = diagnostic_with(advisory_kind("RUSTSEC-2024-0001"), "advisory summary");

        let vuln_keys = parse_result.vulnerability_keys(&HashMap::new(), None);
        let mut severities = HashMap::new();
        severities.insert(
            (
                deps_core::test_util::vuln_key("dep-0"),
                deps_core::test_util::osv_id("RUSTSEC-2024-0001"),
            ),
            AdvisoryFacts {
                severity: VulnSeverity::Critical,
                text: "RUSTSEC-2024-0001: advisory summary".to_string(),
            },
        );

        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &severities,
            &vuln_keys,
            &HashMap::new(),
        );
        assert_eq!(
            finding.advisory,
            Some(AdvisoryFacts {
                severity: VulnSeverity::Critical,
                text: "RUSTSEC-2024-0001: advisory summary".to_string(),
            })
        );
    }

    #[test]
    fn test_to_finding_advisory_severity_is_none_for_an_unindexed_code() {
        let parse_result = dep_index_with_one_dependency();
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic = diagnostic_with(advisory_kind("RUSTSEC-2024-0001"), "advisory summary");
        let vuln_keys = parse_result.vulnerability_keys(&HashMap::new(), None);

        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &HashMap::new(),
            &vuln_keys,
            &HashMap::new(),
        );
        assert!(finding.advisory.is_none());
    }

    /// Regression test for issue #1077 review #4: no matching dependency occurrence at all
    /// (an empty `dep_index`/`vuln_keys`, e.g. a document-level diagnostic) must resolve to
    /// `None`, not panic.
    #[test]
    fn test_to_finding_advisory_severity_is_none_without_a_matched_dependency() {
        let parse_result = empty_dep_index();
        let dep_index = DependencyIndex::build(parse_result.as_ref());
        let diagnostic = diagnostic_with(advisory_kind("RUSTSEC-2024-0001"), "advisory summary");
        let mut severities = HashMap::new();
        severities.insert(
            (
                deps_core::test_util::vuln_key("dep-0"),
                deps_core::test_util::osv_id("RUSTSEC-2024-0001"),
            ),
            AdvisoryFacts {
                severity: VulnSeverity::Critical,
                text: "RUSTSEC-2024-0001: advisory summary".to_string(),
            },
        );

        let finding = to_finding(
            EcosystemId::Cargo,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostic,
            &severities,
            &VulnKeys::default(),
            &HashMap::new(),
        );
        assert!(finding.advisory.is_none());
    }

    #[test]
    fn unqueryable_repository_note_gives_no_token_advice() {
        let map: VulnerabilityMap = HashMap::from([(
            deps_core::test_util::vuln_key("a"),
            ScanOutcome::Skipped(SkipReason::UnresolvedRepositorySource),
        )]);
        let coverage = OsvCoverage::from_vulnerabilities(
            Some(&map),
            deps_core::osv::LockPresence::Absent,
            &HashSet::new(),
        );

        assert_eq!(coverage.unchecked(), 1);
        assert_eq!(
            coverage.note().as_deref(),
            Some(
                "vulnerability data not checked for 1 dependency (bound to a repository that cannot be queried)"
            )
        );
    }

    /// #2524: each invalid-declaration cause gets its own wording, and all of them count as
    /// unchecked.
    #[test]
    fn invalid_declarations_are_reported_per_cause() {
        let occurrence = |reason| InvalidDeclarationOccurrence {
            range: Range::default(),
            key: "k".to_string(),
            reason,
        };
        let coverage = OsvCoverage::default().with_invalid_declarations(&[
            occurrence(InvalidDeclarationReason::MalformedCoordinate),
            occurrence(InvalidDeclarationReason::MissingCoordinate),
            occurrence(InvalidDeclarationReason::UnresolvedImport),
            occurrence(InvalidDeclarationReason::ReplacedByWorkspace),
        ]);

        assert_eq!(coverage.unchecked(), 4);
        assert_eq!(
            coverage.note().as_deref(),
            Some(
                "vulnerability data not checked for 2 declarations that could not be read; \
                 vulnerability data not checked for 1 declaration whose imported file could not be checked; \
                 vulnerability data not checked for 1 declaration replaced by a workspace file"
            )
        );
        let mut total = OsvCoverage::default();
        total.add(&coverage);
        total.add(&coverage);
        assert_eq!(total.unchecked(), 8);
    }

    /// #2487: every gap class counts as unchecked and is reported on exactly one stderr line.
    #[test]
    fn every_coverage_gap_is_counted_and_reported_once() {
        for gap in CoverageGap::ALL {
            let mut coverage = OsvCoverage::default();
            *coverage.slot(gap) = 1;
            let mut total = OsvCoverage::default();
            total.add(&coverage);

            assert_eq!(total.unchecked(), 1, "{gap:?}");
            assert_ne!(
                total.note().is_some(),
                total.lock_alternatives_warning().is_some(),
                "{gap:?}"
            );
        }
    }

    /// #2658: an invalid record names its own cause, and another gap keeps its note beside it.
    #[test]
    fn invalid_advisory_record_is_noted_without_the_truncation_advice() {
        let skipped = |name, reason| {
            (
                deps_core::test_util::vuln_key(name),
                ScanOutcome::Skipped(reason),
            )
        };
        let note = |map: VulnerabilityMap| {
            OsvCoverage::from_vulnerabilities(
                Some(&map),
                deps_core::osv::LockPresence::Absent,
                &HashSet::new(),
            )
            .note()
        };
        let invalid = "vulnerability data incomplete for 1 dependency (the advisory source \
                       returned an invalid record)";

        assert_eq!(
            note(HashMap::from([skipped(
                "a",
                SkipReason::InvalidAdvisoryRecord
            )]))
            .as_deref(),
            Some(invalid)
        );
        let mixed = note(HashMap::from([
            skipped("a", SkipReason::InvalidAdvisoryRecord),
            skipped("b", SkipReason::Truncated),
        ]))
        .expect("two gaps are noted");
        assert!(mixed.contains("vulnerability scan incomplete for 1 dependency"));
        assert!(mixed.ends_with(invalid), "{mixed}");
    }

    #[test]
    fn private_registry_skip_is_counted_and_noted() {
        let map: VulnerabilityMap = HashMap::from([(
            deps_core::test_util::vuln_key("a"),
            ScanOutcome::Skipped(SkipReason::PrivateRegistrySource),
        )]);
        let coverage = OsvCoverage::from_vulnerabilities(
            Some(&map),
            deps_core::osv::LockPresence::Absent,
            &HashSet::new(),
        );

        assert_eq!(coverage.unchecked(), 1);
        assert_eq!(
            coverage.note().as_deref(),
            Some("vulnerability data not checked for 1 dependency (bound to a private registry)")
        );
    }

    #[test]
    fn test_osv_coverage_counts_each_gap_class_and_ignores_input_limited_skips() {
        use deps_core::osv::LockPresence;

        let mut map: VulnerabilityMap = HashMap::new();
        for (name, reason) in [
            ("a", SkipReason::UnverifiedRegistrySource),
            ("b", SkipReason::QueryFailed),
            ("c", SkipReason::Truncated),
            ("d", SkipReason::NonRegistrySource),
            ("e", SkipReason::UnmatchableVersion),
            ("f", SkipReason::NoConcreteVersion),
        ] {
            map.insert(
                deps_core::test_util::vuln_key(name),
                ScanOutcome::Skipped(reason),
            );
        }
        assert_eq!(
            OsvCoverage::from_vulnerabilities(Some(&map), LockPresence::Absent, &HashSet::new()),
            OsvCoverage::new(1, 1).with_query_failed(1),
            "a failed query is counted apart from other incomplete scans"
        );
        assert_eq!(
            OsvCoverage::from_vulnerabilities(Some(&map), LockPresence::Found, &HashSet::new()),
            OsvCoverage::new(1, 2).with_query_failed(1),
            "a dependency missing from an existing lock file is a coverage gap"
        );
        let unlocked = HashSet::from([deps_core::test_util::vuln_key("f")]);
        assert_eq!(
            OsvCoverage::from_vulnerabilities(Some(&map), LockPresence::Found, &unlocked),
            OsvCoverage::new(1, 1).with_query_failed(1),
            "a peer dependency never appears in the lock file"
        );
        assert!(OsvCoverage::needs_lock_presence(Some(&map)));
        assert!(!OsvCoverage::needs_lock_presence(None));
        assert_eq!(
            OsvCoverage::from_vulnerabilities(None, LockPresence::Found, &HashSet::new()),
            OsvCoverage::default()
        );
    }

    #[test]
    fn test_osv_coverage_note_names_both_classes() {
        let note = OsvCoverage::new(1, 2).note().expect("note");
        assert!(note.contains("not checked for 1 dependency (registry not verified"));
        assert!(note.contains("scan incomplete for 2 dependencies"));
        assert!(note.contains("GITHUB_TOKEN"));
        assert!(!note.contains("query failed"));
    }

    /// #1981, #1997: unchecked lock alternatives get their own warning that names the nearest
    /// entries and never suggests a token, and the registry note stays free of them.
    #[test]
    fn test_osv_coverage_warns_separately_about_unchecked_lock_alternatives() {
        let coverage = OsvCoverage::default().with_lock_alternatives_unchecked(2);
        let warning = coverage.lock_alternatives_warning().expect("warning");
        assert!(warning.contains(
            "not every lock-file entry satisfying the requirement was checked for 2 dependencies"
        ));
        assert!(warning.contains("16 entries nearest the in-use version"));
        assert!(!warning.contains("GITHUB_TOKEN"));
        assert_eq!(coverage.note(), None);
        assert_eq!(coverage.unchecked(), 2);
        assert_eq!(OsvCoverage::default().lock_alternatives_warning(), None);
    }

    /// #2017: a vulnerable dependency whose overflow is only a lower bound is a lock-alternative
    /// gap; an exact overflow or a complete list is not.
    #[test]
    fn test_osv_coverage_counts_vulnerable_lower_bound_overflow_as_unchecked_lock_alternatives() {
        use deps_core::osv::{Capped, DependencyVulnerabilities, LockPresence};

        let vulnerable = |name: &str, advisories: Capped<Arc<deps_core::osv::Advisory>>| {
            (
                deps_core::test_util::vuln_key(name),
                ScanOutcome::Vulnerable(DependencyVulnerabilities::new(advisories)),
            )
        };
        let coverage = |entries: Vec<_>| {
            let map: VulnerabilityMap = entries.into_iter().collect();
            OsvCoverage::from_vulnerabilities(Some(&map), LockPresence::Found, &HashSet::new())
        };

        assert_eq!(
            coverage(vec![vulnerable(
                "lodash",
                Capped::new(vec![], 0).with_total_as_lower_bound()
            )]),
            OsvCoverage::default().with_lock_alternatives_unchecked(1)
        );
        assert_eq!(
            coverage(vec![vulnerable("exact", Capped::new(vec![], 3))]),
            OsvCoverage::default(),
            "an exact overflow is fully counted"
        );
        assert_eq!(
            coverage(vec![vulnerable("complete", Capped::new(vec![], 0))]),
            OsvCoverage::default()
        );
    }

    #[test]
    fn test_osv_coverage_note_names_query_failure_separately() {
        let coverage = OsvCoverage::new(0, 1).with_query_failed(2);
        let note = coverage.note().expect("note");
        assert!(
            note.contains("vulnerability data unavailable for 2 dependencies (OSV query failed)")
        );
        assert!(note.contains("scan incomplete for 1 dependency"));
        assert_eq!(coverage.unchecked(), 3);
        let only = OsvCoverage::default()
            .with_query_failed(1)
            .note()
            .expect("note");
        assert_eq!(
            only,
            "vulnerability data unavailable for 1 dependency (OSV query failed)"
        );
    }

    #[test]
    fn test_fail_on_tokens_are_additive() {
        let lone = FailOnPolicy::from_tokens(&[FailOnToken::Unchecked]);
        assert_eq!(
            lone.categories(),
            FailOnPolicy::default_categories().categories()
        );
        assert_eq!(lone.coverage_gate(), CoverageGate::Fail);

        let explicit = FailOnPolicy::from_tokens(&[
            FailOnToken::Category(Category::Outdated),
            FailOnToken::Unchecked,
        ]);
        assert_eq!(explicit.categories(), [Category::Outdated]);
        assert_eq!(explicit.coverage_gate(), CoverageGate::Fail);

        let none = FailOnPolicy::from_tokens(&[]);
        assert_eq!(none.coverage_gate(), CoverageGate::Ignore);
        assert_eq!(
            none.categories(),
            FailOnPolicy::default_categories().categories()
        );
    }

    #[test]
    fn test_advisory_index_collects_from_vulnerable_outcomes() {
        use deps_core::osv::{Advisory, Capped, DependencyVulnerabilities};
        use std::sync::Arc;

        let advisory = Advisory::new(
            "RUSTSEC-2024-0001".to_string(),
            "2024-01-01T00:00:00Z".to_string(),
            VulnSeverity::High,
        )
        .expect("valid osv id");
        let dv = DependencyVulnerabilities::new(Capped::new(vec![Arc::new(advisory)], 1));
        let mut map: VulnerabilityMap = HashMap::new();
        map.insert(
            deps_core::test_util::vuln_key("serde"),
            ScanOutcome::Vulnerable(dv),
        );

        let index = advisory_index(Some(&map));
        assert_eq!(
            index
                .get(&(
                    deps_core::test_util::vuln_key("serde"),
                    deps_core::test_util::osv_id("RUSTSEC-2024-0001")
                ))
                .map(|facts| facts.severity),
            Some(VulnSeverity::High)
        );
    }

    /// Regression test for issue #1077 review #4: two different dependencies whose OSV
    /// records legitimately share one advisory id must not let one silently overwrite the
    /// other's severity bucket.
    #[test]
    fn test_advisory_index_does_not_collide_across_dependencies_sharing_an_advisory_id() {
        use deps_core::osv::{Advisory, Capped, DependencyVulnerabilities};
        use std::sync::Arc;

        let advisory_for = |severity: VulnSeverity| {
            Arc::new(
                Advisory::new(
                    "GHSA-shared-id".to_string(),
                    "2024-01-01T00:00:00Z".to_string(),
                    severity,
                )
                .expect("valid osv id"),
            )
        };
        let mut map: VulnerabilityMap = HashMap::new();
        map.insert(
            deps_core::test_util::vuln_key("package-a"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
                vec![advisory_for(VulnSeverity::Critical)],
                1,
            ))),
        );
        map.insert(
            deps_core::test_util::vuln_key("package-b"),
            ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
                vec![advisory_for(VulnSeverity::Low)],
                1,
            ))),
        );

        let index = advisory_index(Some(&map));
        assert_eq!(
            index
                .get(&(
                    deps_core::test_util::vuln_key("package-a"),
                    deps_core::test_util::osv_id("GHSA-shared-id")
                ))
                .map(|facts| facts.severity),
            Some(VulnSeverity::Critical)
        );
        assert_eq!(
            index
                .get(&(
                    deps_core::test_util::vuln_key("package-b"),
                    deps_core::test_util::osv_id("GHSA-shared-id")
                ))
                .map(|facts| facts.severity),
            Some(VulnSeverity::Low)
        );
    }

    #[test]
    fn test_advisory_index_empty_without_vulnerabilities() {
        assert!(advisory_index(None).is_empty());
    }

    /// Spec 075 SC-007/FR-006: `ManifestAnalysis::version_data()` finally wires live GOSSIP
    /// prefetch data into `check`'s diagnostic generation (`version_data()` never called
    /// `with_gossip_prefetch` before this field existed) — an `Outdated` dependency with an
    /// active GOSSIP cooldown finding for its exact `latest` renders the GOSSIP-attributed
    /// message, not the unattributed local-heuristic one, through the same
    /// `ecosystem.generate_diagnostics`/`generate_diagnostics_from_cache` path `check_manifest`
    /// uses — and that message survives unchanged into the `to_finding`-produced
    /// [`CheckFinding`].
    #[test]
    fn test_check_pipeline_surfaces_gossip_cooldown_wording_via_version_data() {
        use crate::analyze::ManifestAnalysis;
        use deps_core::position::{Position, Range as PosRange};
        use deps_core::test_util::stub_gossip_findings;
        use deps_core::{Dependency, GossipCooldown, GossipRiskLevel, PublishTime};
        use std::collections::HashSet;

        struct FixtureDep {
            name: PackageName,
            version_req: deps_core::VersionReq,
            version_range: PosRange,
        }
        deps_core::impl_unprobed_dependency!(FixtureDep);
        impl Dependency for FixtureDep {
            fn name(&self) -> &PackageName {
                &self.name
            }
            fn name_range(&self) -> PosRange {
                PosRange::new(Position::new(0, 0), Position::new(0, 5))
            }
            fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
                Some(&self.version_req)
            }
            fn version_range(&self) -> Option<PosRange> {
                Some(self.version_range)
            }
            fn source(&self) -> deps_core::parser::DependencySource {
                deps_core::parser::DependencySource::Registry
            }
        }

        struct FixtureParseResult {
            dep: FixtureDep,
            uri: url::Url,
        }
        impl deps_core::ParseResult for FixtureParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                vec![&self.dep]
            }
            fn workspace_root(&self) -> Option<&Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
        }
        impl deps_core::TypedParseResult for FixtureParseResult {
            type Dep = FixtureDep;
            fn own_dependencies(&self) -> &[FixtureDep] {
                std::slice::from_ref(&self.dep)
            }
        }

        let uri: url::Url = "file:///project/Cargo.toml".parse().expect("valid URI");
        let fixture = || FixtureParseResult {
            dep: FixtureDep {
                name: PackageName::new("serde"),
                version_req: deps_core::VersionReq::new("1.0"),
                version_range: PosRange::new(Position::new(0, 10), Position::new(0, 20)),
            },
            uri: uri.clone(),
        };
        let formatter = STUB_FORMATTER.for_dependency::<FixtureDep>();
        let parse_result =
            deps_core::test_util::stub_document_with(fixture(), formatter, EcosystemId::Cargo);

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("serde"),
            deps_core::lsp_helpers::PackageVersions::latest_only("2.0.0"),
        );

        let mut gossip_findings = HashMap::new();
        gossip_findings.insert(
            NormalizedName::for_test("serde"),
            stub_gossip_findings(
                "2.0.0",
                Some(GossipCooldown::new(
                    PublishTime::from_unix_secs(PublishTime::now().as_unix_secs() + 1_000),
                    GossipRiskLevel::High,
                )),
            )
            .into(),
        );

        let analysis = ManifestAnalysis {
            parse_result,
            uri: uri.clone(),
            now: PublishTime::now(),
            ecosystem_id: EcosystemId::Cargo,
            cached_versions: cached_versions.clone(),
            resolved_versions: HashMap::new(),
            resolved_version_candidates: HashMap::new(),
            outcomes: deps_core::lsp_helpers::DependencyOutcomes::new(),
            vulnerabilities: None,
            latest_status: None,
            fallback_status: None,
            cooldown_fallback_view: None,
            gossip_findings,
            licenses: HashMap::new(),
            license_policy: deps_core::licenses::LicensePolicy::default(),
            license_source: deps_core::LicenseSource::default(),
            network: deps_core::NetworkMode::Online,
            fetch_failed: HashSet::new(),
            registry_unreachable: false,
            license_fetch_incomplete: false,
            probe_report: deps_core::lsp_helpers::ProbeReport::default(),
        };

        let diagnostics = deps_core::lsp_helpers::generate_diagnostics_from_cache(
            &fixture(),
            analysis.version_data(),
            &formatter,
            &uri,
            deps_core::FreshnessSettings::default(),
            deps_core::lsp_helpers::DiagnosticSeverities::default(),
            PublishTime::now(),
        );

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert!(
            diagnostics[0].message().contains("deps.dev/GOSSIP"),
            "check's diagnostic generation must consult live GOSSIP prefetch data: {}",
            diagnostics[0].message()
        );

        let dep_index = DependencyIndex::build(analysis.parse_result.as_ref());
        let finding = to_finding(
            analysis.ecosystem_id,
            Path::new("Cargo.toml"),
            &dep_index,
            &STUB_FORMATTER,
            diagnostics.into_iter().next().expect("one diagnostic"),
            &HashMap::new(),
            &VulnKeys::default(),
            &cached_versions,
        );
        assert_eq!(finding.category(), Category::Outdated);
        assert!(
            finding.message.contains("deps.dev/GOSSIP"),
            "the GOSSIP wording must survive into the SARIF finding: {}",
            finding.message
        );
    }

    #[cfg(all(unix, feature = "gradle", feature = "test-util"))]
    #[tokio::test]
    async fn check_manifest_surfaces_single_walk_gap_and_lock_presence_on_unreadable_legacy_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        let manifest_path = root.join("build.gradle");
        let content = "dependencies {\n    implementation 'com.example:lib:1.+'\n}\n";
        std::fs::write(&manifest_path, content).expect("write build.gradle");
        let locks_dir = root.join("gradle/dependency-locks");
        std::fs::create_dir_all(&locks_dir).expect("mkdir dependency-locks");
        std::fs::write(locks_dir.join("compileClasspath.lockfile"), "empty=\n")
            .expect("write lockfile");
        let Some(_denied) = deps_core::fs_probe::deny_read(&locks_dir) else {
            return;
        };

        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem: Arc<dyn Ecosystem> =
            Arc::new(deps_engine::setup::GradleEcosystem::new(Arc::clone(&cache)));
        let mut policy = deps_core::policy_config::PolicyConfig::default();
        policy.network.offline = true;
        let ctx = CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(deps_core::osv::OsvClient::new(Arc::clone(&cache))),
            deps_dev: Arc::new(deps_core::deps_dev::DepsDevClient::new(Arc::clone(&cache))),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
            policy,
        };

        let analyzed = crate::analyze::analyze_manifest_with_gaps(
            &ecosystem,
            &manifest_path,
            content,
            &ctx,
            crate::analyze::AnalysisScope::all(),
        )
        .await
        .expect("analyze_manifest_with_gaps");
        assert_eq!(analyzed.lock_presence, LockPresence::Found);
        assert_eq!(analyzed.walk_gaps.as_slice().len(), 1);
        assert!(analyzed.walk_gaps.any_unreadable());

        let result = check_manifest(
            &ecosystem,
            &manifest_path,
            Path::new("build.gradle"),
            content,
            &ctx,
        )
        .await
        .expect("check_manifest");
        assert_eq!(
            result.walk_gaps.as_slice().len(),
            1,
            "walk_gaps must not be duplicated by check_manifest: {:?}",
            result.walk_gaps
        );
        assert!(result.walk_gaps.any_unreadable());
    }

    #[test]
    fn format_walk_gap_renders_each_variant_with_sanitized_paths() {
        use deps_core::fs_probe::WalkGap;

        let unreadable = format_walk_gap(&WalkGap::Unreadable {
            dir: PathBuf::from("gradle/\x1b[31mdependency-locks"),
            kind: std::io::ErrorKind::PermissionDenied,
        });
        assert!(!unreadable.contains('\x1b'));
        assert!(unreadable.contains("could not read lock directory"));

        let truncated = format_walk_gap(&WalkGap::Truncated {
            dir: PathBuf::from("gradle/dependency-locks"),
        });
        assert!(truncated.contains("exceeded the scan entry cap"));

        let symlink = format_walk_gap(&WalkGap::Symlink {
            path: PathBuf::from("gradle/dependency-locks"),
        });
        assert!(symlink.contains("was not followed"));

        let budget = format_walk_gap(&WalkGap::Budget {
            dir: PathBuf::from("gradle/dependency-locks"),
        });
        assert!(budget.contains("walk stopped"));
    }
}
