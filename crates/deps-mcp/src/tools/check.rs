//! `check_manifest`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use deps_cli::analyze::{ManifestLocation, UnsavedManifest};
use deps_cli::format::json::{FindingDocument, SeverityToken, to_document};
use deps_cli::report::{
    Anchor, Category, CheckReport, DependencyFacts, InspectDepth, ManifestInspection,
    format_walk_gap, inspect_manifest,
};
use deps_core::deps_dev::ProvenanceStatus;
use deps_core::lsp_helpers::LatestSatisfying;
use deps_core::operator_routing::{OperatorRoute, UnreadSource};
use deps_core::osv::observe_go_index_gap;
use deps_core::parser::DependencySource;
use deps_core::{Ecosystem, EcosystemId, parse_manifest_blocking};
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::private::blocking;
use super::{CoverageNotice, EcosystemParam, identity_name, unknown_ecosystem};
use crate::failure::{Failure, FailureKind};
use crate::server::State;
use crate::workspace::{
    SourceName, VirtualPath, WorkspaceRoot, hint_path, load_manifest, too_large,
};

/// Most unread index sources listed in one reply.
const MAX_UNREAD_SOURCES: usize = 20;

/// Where the text of a manifest comes from.
enum Origin {
    /// A file in this directory of the workspace.
    File(PathBuf),
    /// Text the caller sent, read as if it lay in this directory of the workspace.
    UnsavedText(PathBuf),
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    source: Source,
}

/// A manifest file in the workspace, or unsaved manifest text.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(untagged, deny_unknown_fields)]
enum Source {
    Path {
        path: String,
    },
    Text {
        text: String,
        #[serde(default)]
        ecosystem: Option<EcosystemParam>,
        #[serde(default)]
        virtual_path: Option<String>,
    },
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct Output {
    manifest: String,
    ecosystem: &'static str,
    dependencies: Vec<Dependency>,
    findings: Vec<Finding>,
    /// Number of findings per category.
    summary: BTreeMap<FindingCategory, usize>,
    coverage: Coverage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    coverage_notices: Vec<CoverageNotice>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct Dependency {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    requirement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    in_use: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_published_at: Option<String>,
    /// Absent when not evaluated.
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_satisfying: Option<Satisfying>,
    /// Empty means not known, never unlicensed.
    licenses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust: Option<Trust>,
    /// Categories of the findings about this dependency.
    findings: Vec<FindingCategory>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(tag = "status", rename_all = "snake_case")]
enum Satisfying {
    Listed {
        version: String,
    },
    None,
    /// The requirement cannot be answered from a version list.
    Unmodellable,
}

impl From<&LatestSatisfying> for Satisfying {
    fn from(answer: &LatestSatisfying) -> Self {
        match answer {
            LatestSatisfying::Listed(version) => Self::Listed {
                version: version.as_str().to_string(),
            },
            LatestSatisfying::NoneListed => Self::None,
            LatestSatisfying::Unmodellable => Self::Unmodellable,
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct Trust {
    #[serde(skip_serializing_if = "Option::is_none")]
    scorecard: Option<Scorecard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<Provenance>,
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
enum Provenance {
    Verified,
    Unverified,
    None,
}

impl Provenance {
    const fn from_status(status: ProvenanceStatus) -> Option<Self> {
        match status {
            ProvenanceStatus::Verified => Some(Self::Verified),
            ProvenanceStatus::Unverified => Some(Self::Unverified),
            ProvenanceStatus::None => Some(Self::None),
            _ => Option::None,
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct Scorecard {
    score: f32,
    self_reported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "kebab-case")]
enum FindingCategory {
    Outdated,
    Yanked,
    Vulnerable,
    Unsatisfiable,
    MutableRef,
    ShaCommentMismatch,
    UnknownRef,
    License,
    Deprecated,
    Quarantined,
    Other,
}

impl From<Category> for FindingCategory {
    fn from(category: Category) -> Self {
        match category {
            Category::Outdated => Self::Outdated,
            Category::Yanked => Self::Yanked,
            Category::Vulnerable => Self::Vulnerable,
            Category::Unsatisfiable => Self::Unsatisfiable,
            Category::MutableRefPin => Self::MutableRef,
            Category::ShaCommentMismatch => Self::ShaCommentMismatch,
            Category::UnknownRef => Self::UnknownRef,
            Category::License => Self::License,
            Category::Deprecated => Self::Deprecated,
            Category::Quarantined => Self::Quarantined,
            Category::Other => Self::Other,
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
enum FindingSeverity {
    Error,
    Warning,
    Information,
    Hint,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
enum LockAnchor {
    /// Lock data next to the manifest was readable.
    File,
    /// Unsaved text has none.
    None,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct Finding {
    ecosystem: &'static str,
    manifest_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependency_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requirement: Option<String>,
    category: FindingCategory,
    severity: FindingSeverity,
    range: super::suggest::Range,
    message: String,
}

impl From<FindingDocument> for Finding {
    fn from(finding: FindingDocument) -> Self {
        Self {
            ecosystem: finding.ecosystem.0.id(),
            manifest_path: finding.manifest_path,
            dependency_name: finding.dependency_name,
            requirement: finding.requirement,
            category: finding.category.into(),
            severity: match finding.severity {
                SeverityToken::Error => FindingSeverity::Error,
                SeverityToken::Warning => FindingSeverity::Warning,
                SeverityToken::Information => FindingSeverity::Information,
                SeverityToken::Hint => FindingSeverity::Hint,
            },
            range: super::suggest::Range {
                start: super::suggest::Position {
                    line: finding.range.start.line,
                    character: finding.range.start.character,
                },
                end: super::suggest::Position {
                    line: finding.range.end.line,
                    character: finding.range.end.character,
                },
            },
            message: finding.message,
        }
    }
}

/// What the check could not determine.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct Coverage {
    registry_unreachable: bool,
    license_fetch_incomplete: bool,
    /// Dependencies not checked against OSV.dev; all of them when the scan did not run.
    osv_unchecked: usize,
    ref_probes_unanswered: usize,
    identity_lookups_incomplete: usize,
    lock_gaps: Vec<String>,
    latest_satisfying_unresolved: usize,
    trust_unavailable: usize,
    trust_cap_reached: bool,
    anchor: LockAnchor,
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated_at: Option<usize>,
}

pub(crate) async fn check(state: &Arc<State>, input: Input) -> Result<Output, Failure> {
    let (output, gap) = observe_go_index_gap(Box::pin(analyze(state, input))).await;
    let mut output = output?;
    output
        .coverage_notices
        .extend(gap.map(CoverageNotice::from));
    Ok(output)
}

async fn analyze(state: &Arc<State>, input: Input) -> Result<Output, Failure> {
    match input.source {
        Source::Path { path } => {
            let shared = Arc::clone(state);
            let loaded = tokio::task::spawn_blocking(move || {
                load_manifest(&shared.root, shared.handles.ecosystem_registry(), &path)
            })
            .await
            .map_err(|_| Failure::new(FailureKind::ReadFailed, "reading the file failed"))??;
            let mut output = inspect(
                state,
                &loaded.ecosystem,
                ManifestLocation::File(&loaded.uri_path),
                &loaded.display,
                &loaded.content,
            )
            .await?;
            let uri = url::Url::from_file_path(&loaded.uri_path).map_err(|()| unparsed())?;
            let dir = loaded
                .uri_path
                .parent()
                .unwrap_or_else(|| state.root.path());
            let origin = Origin::File(dir.to_path_buf());
            let manifest = (&loaded.ecosystem, &uri, loaded.content.as_str());
            output
                .coverage_notices
                .extend(routing_notices(state, manifest, origin).await?);
            Ok(output)
        }
        Source::Text {
            text,
            ecosystem,
            virtual_path,
        } => {
            if text.len() as u64 > deps_cli::MAX_MANIFEST_FILE_SIZE {
                return Err(too_large());
            }
            let registry = state.handles.ecosystem_registry();
            let hint = ecosystem
                .map(|param| registry.get(param.id()?).ok_or_else(unknown_ecosystem))
                .transpose()?;
            let virtual_path = match (&virtual_path, &hint) {
                (Some(raw), _) => VirtualPath::parse(raw)?,
                (None, Some(hint)) => hint_path(hint.as_ref())?,
                (None, None) => {
                    return Err(Failure::invalid_input(
                        "text needs an ecosystem or a virtual_path",
                    ));
                }
            };
            let routed = virtual_path.route(registry)?;
            if hint.is_some_and(|hint| hint.ecosystem_id() != routed.ecosystem_id()) {
                return Err(Failure::new(
                    FailureKind::EcosystemMismatch,
                    "virtual_path belongs to another ecosystem than the hint",
                ));
            }
            let display = std::path::PathBuf::from(virtual_path.raw());
            let unsaved = UnsavedManifest::new(virtual_path.uri().clone(), display.clone())
                .ok_or_else(|| Failure::invalid_input("virtual_path does not name unsaved text"))?;
            let mut output = inspect(
                state,
                &routed,
                ManifestLocation::Unsaved(&unsaved),
                &display,
                &text,
            )
            .await?;
            let manifest = (&routed, virtual_path.uri(), text.as_str());
            let mut dir = state.root.path().join(virtual_path.raw());
            dir.pop();
            output
                .coverage_notices
                .extend(routing_notices(state, manifest, Origin::UnsavedText(dir)).await?);
            Ok(output)
        }
    }
}

fn unparsed() -> Failure {
    Failure::new(FailureKind::ParseFailed, "the manifest could not be parsed")
}

/// What the routing of the manifest's packages left unchecked: the operator setting that kept
/// dependencies off public registries, else the index declarations that were not read.
async fn routing_notices(
    state: &State,
    (ecosystem, uri, content): (&Arc<dyn Ecosystem>, &url::Url, &str),
    origin: Origin,
) -> Result<Vec<CoverageNotice>, Failure> {
    let project = match &origin {
        Origin::File(dir) => Some(dir.clone()),
        Origin::UnsavedText(_) => None,
    };
    let routes = state.handles.operator_routes().clone();
    let id = ecosystem.ecosystem_id();
    let route = blocking(move || routes.judge(id, project.as_deref())).await?;
    // Nothing to report, so the second parse is spared.
    if !matches!(route, OperatorRoute::NotPublic(_)) && !records_unread_sources(id) {
        return Ok(Vec::new());
    }
    let parsed = parse_manifest_blocking(ecosystem, content, uri)
        .await
        .map_err(|_| unparsed())?;
    if let OperatorRoute::NotPublic(setting) = route {
        let kept = parsed
            .dependencies()
            .iter()
            .any(|dependency| dependency.source() == DependencySource::UnresolvedRepository);
        return Ok(kept
            .then_some(CoverageNotice::OperatorRouting { setting })
            .into_iter()
            .collect());
    }
    let sources = parsed.unread_index_sources();
    let root = state.root.clone();
    blocking(move || unread_notices(&root, &sources, &origin)).await
}

/// Whether the parser of `id` records the index declarations it did not read.
const fn records_unread_sources(id: EcosystemId) -> bool {
    match id {
        EcosystemId::Pypi => true,
        EcosystemId::Cargo
        | EcosystemId::Npm
        | EcosystemId::Deno
        | EcosystemId::Go
        | EcosystemId::Bundler
        | EcosystemId::Dart
        | EcosystemId::Maven
        | EcosystemId::Gradle
        | EcosystemId::Swift
        | EcosystemId::Composer
        | EcosystemId::NuGet
        | EcosystemId::GithubActions
        | EcosystemId::GitlabCi
        | EcosystemId::PreCommit => false,
    }
}

/// One notice per name the unread `sources` show, up to the cap, and the number left out.
fn unread_notices(
    root: &WorkspaceRoot,
    sources: &[UnreadSource],
    origin: &Origin,
) -> Vec<CoverageNotice> {
    let (Origin::File(dir) | Origin::UnsavedText(dir)) = origin;
    let named: BTreeSet<String> = sources
        .iter()
        .filter_map(|source| match (root.contain_source(source, dir), origin) {
            (SourceName::Within(name), _) | (SourceName::Outside(name), Origin::File(_)) => {
                Some(name)
            }
            // A caller must not learn from text of its own what is on disk outside the root.
            (SourceName::Outside(_), Origin::UnsavedText(_)) => None,
        })
        .collect();
    let omitted = named.len().saturating_sub(MAX_UNREAD_SOURCES);
    named
        .into_iter()
        .take(MAX_UNREAD_SOURCES)
        .map(|source| CoverageNotice::IndexSourceUnread { source })
        .chain((omitted > 0).then_some(CoverageNotice::IndexSourcesOmitted { count: omitted }))
        .collect()
}

async fn inspect(
    state: &State,
    ecosystem: &Arc<dyn Ecosystem>,
    location: ManifestLocation<'_>,
    display: &std::path::Path,
    content: &str,
) -> Result<Output, Failure> {
    let inspection = inspect_manifest(
        location,
        ecosystem,
        display,
        content,
        &state.context(),
        InspectDepth::Full,
    )
    .await
    .map_err(|error| {
        tracing::debug!(%error, "manifest analysis failed");
        unparsed()
    })?;
    Ok(output(state, ecosystem.ecosystem_id(), display, inspection))
}

fn output(
    state: &State,
    ecosystem: EcosystemId,
    display: &std::path::Path,
    inspection: ManifestInspection,
) -> Output {
    let document = to_document(&CheckReport {
        findings: inspection.findings().to_vec(),
    });
    let findings: Vec<Finding> = document
        .findings
        .into_iter()
        .map(|finding| {
            let mut finding = Finding::from(finding);
            finding.dependency_name = finding
                .dependency_name
                .map(|name| identity_name(ecosystem, &name).to_string());
            finding
        })
        .collect();
    let dependencies: Vec<Dependency> = inspection
        .dependencies()
        .iter()
        .map(|facts| dependency(ecosystem, facts, &findings))
        .collect();
    let result = inspection.result();
    let coverage = Coverage {
        registry_unreachable: result.registry_unreachable,
        license_fetch_incomplete: result.license_fetch_incomplete,
        osv_unchecked: if state.policy.osv_checks().is_active() {
            result.osv_coverage.unchecked()
        } else {
            dependencies.len()
        },
        ref_probes_unanswered: result.probe_report.unanswered(),
        identity_lookups_incomplete: result.probe_report.incomplete_identity_lookups,
        lock_gaps: result
            .walk_gaps
            .as_slice()
            .iter()
            .map(|gap| format_walk_gap(&state.root.contain(gap)))
            .collect(),
        latest_satisfying_unresolved: inspection.latest_satisfying_unresolved(),
        trust_unavailable: inspection.trust_unavailable(),
        trust_cap_reached: inspection.trust_cap_reached(),
        anchor: match inspection.anchor() {
            Anchor::File => LockAnchor::File,
            Anchor::Unsaved => LockAnchor::None,
        },
        truncated_at: inspection.truncated_at(),
    };
    Output {
        manifest: display.display().to_string(),
        ecosystem: ecosystem.id(),
        dependencies,
        findings,
        summary: document
            .summary
            .into_iter()
            .map(|(category, count)| (category.into(), count))
            .collect(),
        coverage,
        coverage_notices: Vec::new(),
    }
}

fn dependency(ecosystem: EcosystemId, facts: &DependencyFacts, findings: &[Finding]) -> Dependency {
    Dependency {
        name: identity_name(ecosystem, facts.name()).to_string(),
        requirement: facts.requirement().map(str::to_string),
        in_use: facts.in_use().map(str::to_string),
        latest: facts.latest().map(str::to_string),
        latest_published_at: facts.latest_published_at().and_then(|at| at.to_rfc3339()),
        latest_satisfying: facts.latest_satisfying().map(Satisfying::from),
        licenses: facts.licenses().to_vec(),
        trust: facts.trust().map(|trust| Trust {
            scorecard: trust.scorecard().map(|score| Scorecard {
                score: score.overall_score,
                self_reported: score.self_reported,
            }),
            provenance: trust.provenance().and_then(Provenance::from_status),
        }),
        findings: facts
            .finding_indices()
            .iter()
            .filter_map(|&index| findings.get(index))
            .map(|finding| finding.category)
            .collect(),
    }
}
