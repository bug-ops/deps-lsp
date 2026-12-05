---
aliases:
  - NuGet/Dart/PyPI package deprecation Plan
tags:
  - sdd
  - plan
  - deprecation
  - nuget
  - dart
  - pypi
created: 2026-12-02
status: shipped
related:
  - "[[spec]]"
  - "[[constitution]]"
---

# Technical Plan: Package-level deprecation for NuGet, Dart and PyPI

> [!info] References
> **Spec**: [[spec]]
> Base `#2308` shipped in PR `#2333`; extended by `#2324` (PEP 792 `quarantined`) and `#2330` (NuGet CPM single-file rename gating) on branch `feat/2321-p2-p3-issue-batch`. All spec clarifications are resolved ([[spec#9. Open Questions]]).

## 1. Architecture

### Approach

No new pipeline for deprecation. The shared deprecation path is capability-gated by `Version::deprecation() -> Option<&Deprecation>` (default `None`):

`Registry::fetch_version_catalog` / `fetch_versions` -> `Version::deprecation()` on the resolved pick (`deps-engine/src/classify/fetch.rs`, `resolved.and_then(|r| r.deprecation.clone())`, with `project_deprecation` fallback) -> `FetchResult::deprecations` -> `DependencyOutcomes` -> `apply_deprecation_rule` / hover `### Deprecated` / `build_replacement_action`.

For `#2324` (PyPI PEP 792 `quarantined`), `Registry::fetch_version_catalog` returns `VersionCatalog { versions, quarantine, deprecation }` so project-level `Quarantine { reason }` survives `"versions": []` and `Pick::Unresolved(NoComparableVersions)`. `fetch_and_classify_package` propagates `PackageOutcome::quarantine` into `FetchResult::quarantines`, `merge_quarantines_after_fetch` merges over `completed_names` (`attempted_names` minus `fetch_failed`), pre-cache `apply_quarantined_rule` emits `DiagnosticKind::Quarantined` (`"quarantined-package"`, `Severity::Error`, immune to `SuppressedKinds::hides`), `fetch_hover_catalog` / `push_quarantine_hover_section` render `### Quarantined`, and `deps-cli` maps `DiagnosticKind::Quarantined` to `Category::Quarantined` (`"quarantined"`) inside `FailOnPolicy::default_categories()`.

For `#2330` (NuGet CPM single-file rename gating), `Dependency::supports_single_file_rename(&self) -> bool` (checked in `offered_replacement_name`) gates `"Replace with X"` per declaration (`NuGetDependency::management: PackageManagement`), backed by `parse_manage_package_versions_centrally` + `CpmCache` (`MtimeFileCache<Option<bool>>`) + `WatchedConfig` on `Directory.Packages.props`.

### Component Diagram

```mermaid
graph TD
    N[NuGet registration catalogEntry.deprecation] --> NV[NuGetVersion.deprecation]
    D[pub.dev isDiscontinued / replacedBy] --> DV[DartVersion.deprecation]
    P[PyPI Simple API project-status] --> PV[PypiVersion.deprecation + quarantine]
    P --> VC[VersionCatalog.quarantine]
    NV --> VT[Version::deprecation]
    DV --> VT
    PV --> VT
    VT --> F[deps-engine fetch: FetchResult.deprecations]
    VC --> FQ[FetchResult.quarantines]
    F --> O[DependencyOutcomes]
    FQ --> O
    O --> DG[apply_deprecation_rule]
    O --> QG[apply_quarantined_rule]
    O --> HV[hover Deprecated + Quarantined]
    O --> CA[build_replacement_action]
    FM[Formatter supports_package_rename + Dependency supports_single_file_rename] --> CA
```

### Key Design Decisions

| Decision | Choice | Rationale | Alternatives Considered |
|----------|--------|-----------|------------------------|
| D1 Source of signal | Native registry fields in all three ecosystems | First-party, structured successor for NuGet/Dart, zero extra request for Dart/PyPI and (default config) NuGet | deps.dev `isDeprecated` (see D6) |
| D2 Package-level carrier | Dart/PyPI: `Option<Arc<Deprecation>>` on every version, built once per response; NuGet: per-version `Option<Deprecation>` from that version's `catalogEntry` | Dart `isDiscontinued` and PyPI `project-status` are package-level; the resolved pick may be any version, so every version must answer. `Arc` avoids cloning strings for hundreds of versions; NuGet's wire signal is genuinely per-version | Clone per version (Composer precedent, wasteful for pypi/pub); new package-level method on `Registry` (wider trait change, rejected: `Version::deprecation()` is the established gate) |
| D3 NuGet fetch gating | Walk the registration index whenever the feed exposes `RegistrationsBaseUrl`, not only when freshness is enabled; extract `deprecation` alongside `published`/`listed` in `accumulate_catalog_entries`. Replace the `freshness.is_enabled()` bool gate with a typed `RegistrationNeeds` (enum: `Skip`, `Walk`) derived from "deprecation always wanted" | Deprecation has no `_enabled` toggle (policy_config note), so detection must not silently depend on an unrelated cooldown setting (FR-011). Default config already pays for the walk (freshness default enabled): zero added requests | Stay silent when freshness off (surprising); fetch only the latest page leaf (more code, same cost) |
| D4 Typed wire enums | `NuGetDeprecationReason {Legacy, CriticalBugs, Other, Unknown}` (`#[serde(other)]` on `Unknown`); `Pep792Status {Active, Archived, Deprecated, Quarantined}` decoded from private `WireProjectStatus` (`#[serde(other)]` `Unknown`); `PackageManagement {Direct, Central}`. Each mapped by an exhaustive `match` (no `_ =>`) | Type-safety rule; a new variant forces the mapping to be revisited. `Unknown` handled explicitly as `None` (PyPI) or generic text (NuGet) | Stringly `reasons: Vec<String>`; bool flags |
| D5 Rename gate | Override `supports_package_rename()` -> `true` in NuGet and Dart formatters; `validate_package_name` runs in `offered_replacement_name`, additionally gated per declaration by `Dependency::supports_single_file_rename()` (`PackageManagement::Direct` for NuGet, `#2330`). PyPI stays default `false` | Only structured fields feed `replacement` (FR-004), and NuGet CPM files never perform unsafe single-file renames (FR-014) | Multi-file `WorkspaceEdit` across `Directory.Packages.props` and projects (deferred); per-`Deprecation` provenance enum (follow-up) |
| D6 deps.dev alternative | Not used. Documented rejection | `DepsDevScope` covers NuGet and PyPI (not Dart), but today `DEPRECATED` collapses into `GossipFindingType::Other` and is never surfaced; wiring it adds a third-party request per dependency, lags upstream, honors offline/private-source gating but carries no structured successor (no replace action), and needs the unverified `isDeprecated`/`deprecatedReason` field names. Native signals are strictly cheaper for PyPI and Dart and equal or better for NuGet | deps.dev as primary for NuGet/PyPI; as a fallback when the native fetch failed (possible follow-up, would reuse `DepsDevScope::target` gates unchanged) |
| D7 Wording | NuGet and PyPI use the default `deprecated_message()`/`deprecated_label()`; Dart overrides to "discontinued" (native term, Composer "abandoned" precedent). PyPI `archived` is expressed in `Deprecation::reason` ("project archived"). PyPI `quarantined` uses `DiagnosticKind::Quarantined` (`"quarantined-package"`, `"Package is quarantined by registry"`, `### Quarantined` hover) | Keeps NFR-USE-001 shape while giving `quarantined` its own security error surface | Single wording everywhere |
| D8 PyPI `quarantined` (`#2324`) | `VersionCatalog` + `Registry::fetch_version_catalog`, `deps_core::Quarantine { reason }`, `DiagnosticKind::Quarantined` (`Severity::Error`), `### Quarantined` hover, and `Category::Quarantined` in `FailOnPolicy::default_categories()` (user-approved `S3`/`L1`) | Quarantine must survive `"versions": []`, `NoComparableVersions`, `version_changed`, transient `fetch_failed`, per-package suppression, and chained index hops | Ignore `quarantined` (original `#2308` deferral, superseded by user-approved `S3`/`L1`) |

## 2. Project Structure

```
crates/deps-core/src/
├── diagnostic.rs             # DiagnosticKind::Quarantined, QUARANTINED_DIAGNOSTIC_CODE
├── ecosystem.rs              # Dependency::supports_single_file_rename() -> bool
├── registry.rs               # Quarantine, VersionCatalog, Version::quarantine(), Registry::fetch_version_catalog()
└── lsp_helpers/
    ├── mod.rs                # DependencyOutcome::quarantine, DependencyOutcomes quarantine methods
    ├── code_actions.rs       # offered_replacement_name checks dep.supports_single_file_rename()
    ├── diagnostics.rs        # apply_quarantined_rule, push_quarantined_diagnostic
    ├── hover.rs              # fetch_hover_catalog, push_quarantine_hover_section, CMD_DOT_FOOTER suppression
    ├── interactive_fetch/    # SharedVersionCatalog, await_interactive_version_catalog, await_shared_catalog
    └── suppression.rs        # DiagnosticKind::Quarantined excluded from SuppressedKinds::hides
crates/deps-nuget/src/
├── registry.rs               # CatalogEntry.deprecation wire type, enrichment carries per-version Deprecation
├── types.rs                  # NuGetVersion.deprecation, NuGetDeprecationReason, PackageManagement::{Direct, Central}
├── parser.rs                 # parse_manage_package_versions_centrally, NuGetParseResult::manage_package_versions_centrally
├── ecosystem.rs              # cpm_cache (MtimeFileCache<Option<bool>>), resolve_management, watched_configs
└── formatter.rs              # supports_package_rename -> true
crates/deps-dart/src/
├── registry.rs               # PackageResponse: isDiscontinued, replacedBy; build Arc<Deprecation> once
├── types.rs                  # DartVersion.deprecation
└── formatter.rs              # supports_package_rename -> true; deprecated_message/label "discontinued"
crates/deps-pypi/src/
├── registry.rs               # SimpleApiResponse: project-status; WireProjectStatus -> Pep792Status; get_catalog_chained; fetch_version_catalog
└── types.rs                  # PypiVersion.{deprecation, quarantine}, Pep792Status
crates/deps-engine/src/classify/
├── fetch.rs                  # PackageOutcome.{quarantine, project_deprecation}, FetchResult::quarantines
└── diff.rs                   # merge_quarantines_after_fetch (keyed on completed_names)
crates/deps-cli/src/
├── analyze.rs                # completed_names + merge_quarantines_after_fetch
├── cli.rs                    # --fail-on quarantined help text
├── format/sarif.rs           # sarif_rule_id -> QUARANTINED_DIAGNOSTIC_CODE
└── report.rs                 # Category::Quarantined in FailOnPolicy::default_categories()
crates/deps-lsp/src/document/
├── diff.rs                   # preserve_cache trace outcomes_quarantined
├── fetch.rs                  # completed_names + merge_quarantines_after_fetch
├── lifecycle.rs              # commit_open_fetch_result quarantines
└── state/signals.rs          # PackageSignals Debug quarantines_count
CHANGELOG.md, book/ (tech-writer), .local/testing/{coverage.md,playbooks/{nuget,dart,pypi}.md,regressions.md}
```

## 3. Data Model

```rust
// deps-core: domain types for #2324 & #2330
pub struct Quarantine { pub reason: Option<String> }
pub struct VersionCatalog {
    pub versions: Vec<Box<dyn Version>>,
    pub quarantine: Option<Quarantine>,
    pub deprecation: Option<Deprecation>,
}

// deps-nuget: wire + CPM types
#[derive(Deserialize)]
struct CatalogDeprecation {
    #[serde(default)] reasons: Vec<NuGetDeprecationReason>,
    #[serde(default)] message: Option<String>,
    #[serde(default, rename = "alternatePackage")] alternate_package: Option<AlternatePackage>,
}
#[derive(Deserialize)]
struct AlternatePackage { id: String /* range ignored */ }

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
enum NuGetDeprecationReason { Legacy, CriticalBugs, Other, #[serde(other)] Unknown }
pub(crate) enum PackageManagement { Direct, Central }

// NuGetVersion gains:
pub deprecation: Option<deps_core::Deprecation>,

// deps-dart: PackageResponse gains
#[serde(default, rename = "isDiscontinued")] is_discontinued: bool,
#[serde(default, rename = "replacedBy")]     replaced_by: Option<String>,
// DartVersion gains: pub deprecation: Option<Arc<deps_core::Deprecation>>,

// deps-pypi: SimpleApiResponse gains
#[serde(default, rename = "project-status")] project_status: Option<ProjectStatus>,
struct ProjectStatus { status: WireProjectStatus, #[serde(default)] reason: Option<String> }
#[derive(Deserialize)] #[serde(rename_all = "lowercase")]
enum WireProjectStatus { Active, Archived, Quarantined, Deprecated, #[serde(other)] Unknown }
pub enum Pep792Status { Active, Archived, Deprecated, Quarantined }
// PypiVersion gains:
//   pub deprecation: Option<Arc<deps_core::Deprecation>>,
//   pub quarantine: Option<Arc<deps_core::Quarantine>>,
```

Mapping (each an exhaustive `match`):

| Source | Result |
|--------|--------|
| NuGet deprecation object | `Deprecation { reason: reason-text(reasons) + message (sanitized downstream), replacement: alternate_package.id if non-empty }`; empty `reasons` and no message -> bare `Deprecation` |
| Dart `isDiscontinued == true` | `Deprecation { reason: None, replacement: replacedBy filtered non-empty }`; `false` -> `None` regardless of `replacedBy` |
| PyPI `Deprecated` | `Deprecation { reason: reason, replacement: None }`, `quarantine: None` |
| PyPI `Archived` | `Deprecation { reason: "project archived" (+ ": {reason}"), replacement: None }`, `quarantine: None` |
| PyPI `Quarantined` | `Quarantine { reason: trimmed_reason }`, `deprecation: None` |
| PyPI `Active`, `Unknown`, absent | `deprecation: None`, `quarantine: None` |

NuGet reason text is a fixed `&'static str` per variant (e.g. `Legacy` -> "legacy package", `CriticalBugs` -> "critical bugs", `Other`/`Unknown` -> none); multiple reasons are joined deterministically in declared order.

### Migrations
None (in-memory types; `NuGetVersion`, `DartVersion`, `PypiVersion` are `#[non_exhaustive]`, so new fields are non-breaking for downstream crates; constructors keep working and default the field to `None`).

## 4. API Design

No LSP surface changes. Existing outputs gain findings:

| Surface | Change |
|---------|--------|
| `textDocument/publishDiagnostics` / pull diagnostics | `DiagnosticKind::Deprecated` (`deprecated`) for NuGet/Dart/PyPI; `DiagnosticKind::Quarantined` (`quarantined-package`, `Severity::Error`) for PyPI `quarantined` |
| `textDocument/hover` | `### Deprecated` section (generic hover path) and `### Quarantined` section (no replacement link); `CMD_DOT_FOOTER` suppressed when NuGet CPM rename was the sole quick-fix |
| `textDocument/codeAction` | `Replace with X` QUICKFIX for Dart and `PackageManagement::Direct` NuGet when a structured replacement exists (suppressed under `PackageManagement::Central`) |
| `deps-cli check` (text/SARIF/JSON) | Same findings through the shared engine; `Category::Quarantined` (`"quarantined"`) in `FailOnPolicy::default_categories()`, SARIF rule id `"quarantined-package"` |

Registry endpoints (no new hosts): NuGet `RegistrationsBaseUrl` index and pages (already used), pub.dev `/api/packages/<name>` (already used), PyPI Simple API with `application/vnd.pypi.simple.v1+json` (already used).

## 5. Integration Points

| System | Direction | Protocol | Notes |
|--------|-----------|----------|-------|
| nuget.org registration hive (`registration5-gz-semver2`) | outbound | HTTPS JSON | existing walk, `TrustedPrefix`-scoped, bounded by `HOVER_RECENT_VERSIONS` and `MAX_EXTERNAL_PAGE_FETCHES` |
| pub.dev API | outbound | HTTPS JSON | same response, two more fields |
| PyPI Simple API | outbound | HTTPS JSON (PEP 691) | same response, `project-status` key (PEP 792) |
| deps.dev | not used | n/a | see D6 |

## 6. Security

- Authentication: unchanged (existing per-feed `RequestAuth`).
- Input validation: all bodies parsed with `parse_json_checked`; wire enums with explicit `Unknown`; empty/whitespace strings normalized to `None`.
- Sensitive data / injection: `reason`, `message` go through `sanitize_advisory_text_for_diagnostic` (bidi/invisible stripping, length cap) and replacement through `sanitize_and_truncate_for_diagnostic` already inside `push_deprecation_diagnostic`; hover path uses its existing sanitization (verify, T-level test).
- Typosquatting: replacement only from `alternatePackage.id` / `replacedBy`; `validate_package_name` gate; edit limited to the guarded name span. PyPI (`Deprecated`, `Archived`, `Quarantined`) never carries a replacement or offers a rename action. Free-text `message`/`reason` is never parsed for names; NuGet `PackageManagement::Central` suppresses single-file rename edits (`supports_single_file_rename() == false`).
- Quarantine integrity (`#2324`): `DiagnosticKind::Quarantined` cannot be suppressed via `diagnostics.suppress` or `diagnostics.ignore`, fails `deps-cli check` by default (`Category::Quarantined`), and halts PyPI fallback index chains on the reporting hop even with `"versions": []`.
- Alternate feeds: NuGet private feeds' registration pages are trusted only within their `TrustedPrefix`; a private feed may legitimately mark packages deprecated, so the finding is shown, but the replacement is offered only for public nuget.org feeds (gated by `source_is_public_registry_content`); a private feed yields a `Deprecation` without a replacement (decided 2026-12-02). Non-`file:` NuGet URIs inspect only the in-memory `<ManagePackageVersionsCentrally>` property without probing disk.

## 7. Testing Strategy

| Level | Framework | What to Test | Coverage Target |
|-------|-----------|-------------|-----------------|
| Unit (wire parsing) | `#[test]` + fixtures | NuGet catalogEntry with/without deprecation, each reason, unknown reason, missing/empty alternatePackage, `parse_manage_package_versions_centrally`; Dart discontinued with/without replacedBy, `false` + replacedBy; PyPI each status (`active`/`archived`/`deprecated`/`quarantined`/unknown), missing key, empty versions | every branch of each mapping |
| Unit (version/engine types) | `#[test]` | `Version::deprecation()` and `Version::quarantine()` accessors; `Arc` sharing; `merge_quarantines_after_fetch` set/clear/retain | all crates |
| Registry integration | `mockito` | end-to-end `get_versions`/`fetch_version_catalog` returns versions/catalog carrying the finding; NuGet registration failure degrades (FR-009); freshness-disabled NuGet still detects (FR-011); PyPI chained index stops on empty-version `quarantined` hop | each crate |
| Engine | `fetch.rs` + `diff.rs` | resolved pick populates `FetchResult::deprecations`; `VersionCatalog::quarantine` populates `FetchResult::quarantines` independently of `versions: []` and `NoComparableVersions` | deprecation + quarantine paths |
| LSP / CLI / acceptance | insta + integration (`crates/deps-lsp/tests/`, `crates/deps-cli/tests/`, `crates/deps-nuget/tests/`) | `acceptance_pypi_quarantined_lsp.rs`, `acceptance_pypi_quarantined_cli.rs`, `sarif_schema.rs`, `acceptance_cpm_rename_gating.rs`, `acceptance_nuget_cpm_watched_config_lsp.rs` | full end-to-end coverage |
| Feature matrix | `cargo hack --each-feature` as in `ci.yml` | each ecosystem crate feature on/off (`deps-pypi`, `deps-nuget`, `deps-dart`) | CI parity |
| Hygiene | CI grep guards | no `assert!(matches!(...))` in new tests | pass |

## 8. Performance Considerations

- Dart/PyPI: two extra serde fields on already-fetched bodies; one `Arc` allocation per response.
- NuGet: no added request in the default config. With freshness disabled the registration walk now runs (D3), bounded to the recent-version window; `HttpCache` revalidates, so on the per-keystroke completion path this adds one concurrent conditional request that `tokio::join!` already overlaps with the flat-container fetch. Completion latency with freshness disabled is measured by the tester; on a regression the walk is skipped on the completion path via the typed `RegistrationNeeds::Skip` (decided 2026-12-02).
- NuGet window risk: the resolved latest pick may fall outside the walked window for packages with very long histories; result is no finding (conservative).

## 9. Rollout Plan

Single PR (no feature flag; additive, default WARNING severity, suppressible). Suggested order: Dart (smallest), PyPI, NuGet. Same PR: CHANGELOG entry (one line plus PR link), `tech-writer` update of the book ecosystem table and the "Composer-only" quick-fix paragraph, `.local/testing/` KB updates (coverage rows, per-ecosystem playbooks, regressions) per `branching.md`. Because `.local/` is not carried into worktrees, KB edits are made in the main checkout.

## 10. Constitution Compliance

| Principle | Status | Notes |
|-----------|--------|-------|
| Type safety / make illegal states unrepresentable | Compliant | typed wire enums, exhaustive matches, `Arc<Deprecation>`, typed `RegistrationNeeds` replaces a bool |
| Reuse `deps-core` for cross-ecosystem logic | Compliant | zero new diagnostic/hover/action code |
| No `unsafe`, `thiserror` errors, `tracing` | Compliant | no new error type needed (degrade to `None`) |
| Registry Integration Gate | Planned | live verification listed in section 7 |
| Typosquatting rule (011) | Compliant | FR-004..FR-006 |
| Docs ownership | Compliant | `book/` via `tech-writer`; specs via sdd agent |

## 11. Risks and Mitigations

| Risk | Impact | Probability | Mitigation |
|------|--------|-------------|------------|
| PEP 792 field names/values differ from assumption | med | med | live verify first; `Unknown` variant degrades safely |
| NuGet `reasons` value set differs | low | med | `Unknown` variant, fixed text only |
| Replace quick fix leaves an invalid version requirement | med | high | decided: rewrite the package name only (Composer parity); document in hover/book |
| Freshness-off completion latency (D3) | low | low | `RegistrationNeeds::Skip` on completion path |
| Private-feed deprecation claims | low | low | sanitization; public-only rename gate (decided) |
| Dart `isDiscontinued` is package-level but pub also has `isUnlisted` | low | low | ignore unlisted; no signal |
| Version-list truncation hides deprecation for NuGet old versions | low | med | accepted; matches 011 "resolved pick" semantics |
| PyPI `quarantined` ignored | resolved (`#2324`) | n/a | resolved per user-approved `S3`/`L1`: `DiagnosticKind::Quarantined` (`"quarantined-package"`), `### Quarantined` hover, and `Category::Quarantined` in `FailOnPolicy::default_categories()` |
| Cross-file NuGet CPM rename (`#2330`) | low | med | single-file gating (`PackageManagement::Central`) prevents unsafe partial edits; multi-file `WorkspaceEdit` and `Directory.Build.props` remain deferred |

Resolved clarifications: see [[spec#9. Open Questions]]. Remaining runtime steps: the live verification of the PEP 792 reason key and NuGet `reasons[]` values before implementation, and the completion-latency measurement by the tester.

## 12. Contracts

| Item | Preconditions | Postconditions | Undefined behaviour |
|------|---------------|----------------|---------------------|
| `NuGetVersion::deprecation()` / `Version::deprecation` impl | version came from `get_versions_with` | `Some` iff its registration catalogEntry carried a deprecation object; `replacement` is `Some` only from non-empty `alternatePackage.id`; never derived from `message` | version not covered by the registration window: result is `None`, not an error |
| NuGet `accumulate_catalog_entries` (extended) | entries from a `TrustedPrefix`-validated page | records `published`, `unlisted`, and per-version `Deprecation` in the enrichment; a malformed `deprecation` object yields no finding for that entry and does not abort the walk | duplicate version strings across pages: last write wins (existing behavior) |
| `get_versions_with` (NuGet, changed gating) | resolvable service index | version list returned on flat-container success regardless of registration outcome; deprecation attached when registration succeeds | feed without `RegistrationsBaseUrl`: no deprecation, no error |
| `parse_versions_response` (Dart) | body parses under `parse_json_checked` | all returned `DartVersion`s share one `Option<Arc<Deprecation>>`; `Some` iff `isDiscontinued == true`; `replacement` non-empty `replacedBy` only | `replacedBy` with `isDiscontinued == false`: ignored |
| PyPI simple response parsing (extended) | PEP 691 JSON body | `parse_simple_api_catalog` populates `Deprecation` for `Deprecated`/`Archived` and `Quarantine { reason }` for `Quarantined` (no `replacement`); `Active`, `Unknown`, absent -> `None`; `PypiRegistry::get_catalog_chained` halts on `catalog.quarantine.is_some()` even with empty `versions` | status string outside the known set: `WireProjectStatus::Unknown` -> `None` |
| `Registry::fetch_version_catalog` (`deps-core`) | valid `VersionQuery` | returns `VersionCatalog { versions, quarantine, deprecation }`; default forwards `fetch_versions` via `VersionCatalog::from_versions`; `PypiRegistry` preserves `quarantine` on empty-version responses | transient errors return `Err` without clearing cached `DependencyOutcome::quarantine` |
| `apply_quarantined_rule` / `Category::Quarantined` | `can_resolve_source(&dep.source())` | emits `DiagnosticKind::Quarantined` (`"quarantined-package"`, `Severity::Error`) pre-cache, immune to `SuppressedKinds::hides` and `Yanked`, orthogonal to `Outdated`/`CMD_DOT_FOOTER`; `deps-cli check` includes `Category::Quarantined` in `FailOnPolicy::default_categories()` | `--fail-on vulnerable` or `--fail-on deprecated` do not fail on `Quarantined` alone |
| `NuGetFormatter`/`DartFormatter::supports_package_rename` & `Dependency::supports_single_file_rename` | none | formatters return `true`; `NuGetDependency::supports_single_file_rename()` returns `true` iff `PackageManagement::Direct`; `Directory.Packages.props` watch triggers `workspace/diagnostic/refresh` on open projects even with empty diff | non-`file:` URIs inspect local `<ManagePackageVersionsCentrally>` only; `Directory.Build.props` inheritance deferred |
| `PypiFormatter::supports_package_rename` | none | remains `false`; no `Replace with` action can be produced for PyPI | n/a |
| `DartFormatter::deprecated_message` / `deprecated_label` | none | returns the "discontinued" wording, static strings | n/a |

## See Also

- [[spec]] — feature specification
- [[tasks]] — implementation tasks (not requested in this run)
- [[MOC-specs]] — all specifications
- [[011-deprecation-replacement-diagnostics/spec|011 spec]] — shipped scope this extends
