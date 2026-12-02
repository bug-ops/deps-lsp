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
status: draft
related:
  - "[[spec]]"
  - "[[constitution]]"
---

# Technical Plan: Package-level deprecation for NuGet, Dart and PyPI

> [!info] References
> **Spec**: [[spec]]
> Open `[NEEDS CLARIFICATION]` markers from the spec are carried into section 11; the choices below are stated defaults, not resolutions.

## 1. Architecture

### Approach

No new pipeline. The shared path already exists and is capability-gated by `Version::deprecation() -> Option<&Deprecation>` (default `None`):

`Registry::get_versions` -> `Version::deprecation()` on the resolved pick (`deps-engine/src/classify/fetch.rs`, `resolved.and_then(|r| r.deprecation.clone())`) -> `FetchResult::deprecations` -> `DependencyOutcomes` -> `push_deprecation_diagnostic` / hover `### Deprecated` / `build_replacement_action`.

The work is therefore confined to three ecosystem crates (parse the wire signal into `Deprecation`, implement `deprecation()` on the version type) plus two formatter hooks (`supports_package_rename`, wording). `deps-core` changes are limited to shared, reusable pieces (see Decisions D3, D5). This satisfies the cross-ecosystem-consistency rule: no ecosystem-local diagnostics, hover or action code.

### Component Diagram

```mermaid
graph TD
    N[NuGet registration catalogEntry.deprecation] --> NV[NuGetVersion.deprecation]
    D[pub.dev isDiscontinued / replacedBy] --> DV[DartVersion.deprecation]
    P[PyPI Simple API project-status] --> PV[PypiVersion.deprecation]
    NV --> VT[Version::deprecation]
    DV --> VT
    PV --> VT
    VT --> F[deps-engine fetch: FetchResult.deprecations]
    F --> O[DependencyOutcomes]
    O --> DG[push_deprecation_diagnostic]
    O --> HV[hover Deprecated section]
    O --> CA[build_replacement_action]
    FM[Formatter supports_package_rename: NuGet, Dart = true; PyPI = false] --> CA
```

### Key Design Decisions

| Decision | Choice | Rationale | Alternatives Considered |
|----------|--------|-----------|------------------------|
| D1 Source of signal | Native registry fields in all three ecosystems | First-party, structured successor for NuGet/Dart, zero extra request for Dart/PyPI and (default config) NuGet | deps.dev `isDeprecated` (see D6) |
| D2 Package-level carrier | Dart/PyPI: `Option<Arc<Deprecation>>` on every version, built once per response; NuGet: per-version `Option<Deprecation>` from that version's `catalogEntry` | Dart `isDiscontinued` and PyPI `project-status` are package-level; the resolved pick may be any version, so every version must answer. `Arc` avoids cloning strings for hundreds of versions; NuGet's wire signal is genuinely per-version | Clone per version (Composer precedent, wasteful for pypi/pub); new package-level method on `Registry` (wider trait change, rejected: `Version::deprecation()` is the established gate) |
| D3 NuGet fetch gating | Walk the registration index whenever the feed exposes `RegistrationsBaseUrl`, not only when freshness is enabled; extract `deprecation` alongside `published`/`listed` in `accumulate_catalog_entries`. Replace the `freshness.is_enabled()` bool gate with a typed `RegistrationNeeds` (enum: `Skip`, `Walk`) derived from "deprecation always wanted" | Deprecation has no `_enabled` toggle (policy_config note), so detection must not silently depend on an unrelated cooldown setting (FR-011). Default config already pays for the walk (freshness default enabled): zero added requests | Stay silent when freshness off (surprising); fetch only the latest page leaf (more code, same cost) |
| D4 Typed wire enums | `NuGetDeprecationReason {Legacy, CriticalBugs, Other, Unknown}` (`#[serde(other)]` on `Unknown`); `PypiProjectStatus {Active, Archived, Quarantined, Deprecated, Unknown}`. Each mapped by an exhaustive `match` (no `_ =>`) | Type-safety rule; a new variant forces the mapping to be revisited. `Unknown` handled explicitly as "no finding" (PyPI) or generic text (NuGet) | Stringly `reasons: Vec<String>`; bool flags |
| D5 Rename gate | Override `supports_package_rename()` -> `true` in NuGet and Dart formatters; `validate_package_name` already runs in `offered_replacement_name`. PyPI stays default `false` | Only structured fields feed `replacement` (FR-004). The gate is per-formatter, unchanged `deps-core` logic | A per-`Deprecation` provenance enum (`Structured`/`FreeText`) instead of a per-ecosystem bool: stricter, but widens the shared type used at 25+ literal sites (#755); recorded as a follow-up idea |
| D6 deps.dev alternative | Not used. Documented rejection | `DepsDevScope` covers NuGet and PyPI (not Dart), but today `DEPRECATED` collapses into `GossipFindingType::Other` and is never surfaced; wiring it adds a third-party request per dependency, lags upstream, honors offline/private-source gating but carries no structured successor (no replace action), and needs the unverified `isDeprecated`/`deprecatedReason` field names. Native signals are strictly cheaper for PyPI and Dart and equal or better for NuGet | deps.dev as primary for NuGet/PyPI; as a fallback when the native fetch failed (possible follow-up, would reuse `DepsDevScope::target` gates unchanged) |
| D7 Wording | NuGet and PyPI use the default `deprecated_message()`/`deprecated_label()`; Dart overrides to "discontinued" (native term, Composer "abandoned" precedent). PyPI `archived` is expressed in `Deprecation::reason` ("project archived") | Keeps NFR-USE-001 shape; one message string per formatter, status detail lives in `reason` | Single wording everywhere |

## 2. Project Structure

```
crates/deps-nuget/src/
├── registry.rs      # CatalogEntry.deprecation wire type, enrichment carries per-version Deprecation, attach to NuGetVersion
├── types.rs         # NuGetVersion.deprecation field + Version::deprecation(); NuGetDeprecationReason
└── formatter.rs     # supports_package_rename -> true
crates/deps-dart/src/
├── registry.rs      # PackageResponse: isDiscontinued, replacedBy; build Arc<Deprecation> once
├── types.rs         # DartVersion.deprecation
├── registry.rs      # impl_version! gains `deprecation:` closure
└── formatter.rs     # supports_package_rename -> true; deprecated_message/label "discontinued"
crates/deps-pypi/src/
├── registry.rs      # SimpleApiResponse: project-status; PypiProjectStatus -> Option<Arc<Deprecation>>
├── types.rs         # PypiVersion.deprecation
└── (formatter.rs)   # no change (supports_package_rename stays false)
crates/deps-core/                 # no behavior change expected; shared test helper only if D3 needs a common type
CHANGELOG.md, book/ (tech-writer), .local/testing/{coverage.md,playbooks/{nuget,dart,pypi}.md,regressions.md}
```

## 3. Data Model

```rust
// deps-nuget: wire types (private to the crate, Deserialize only)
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

// NuGetVersion gains:
pub deprecation: Option<deps_core::Deprecation>,

// deps-dart: PackageResponse gains
#[serde(default, rename = "isDiscontinued")] is_discontinued: bool,
#[serde(default, rename = "replacedBy")]     replaced_by: Option<String>,
// DartVersion gains: pub deprecation: Option<Arc<deps_core::Deprecation>>,

// deps-pypi: SimpleApiResponse gains
#[serde(default, rename = "project-status")] project_status: Option<ProjectStatus>,
struct ProjectStatus { status: PypiProjectStatus, #[serde(default)] reason: Option<String> }
enum PypiProjectStatus { Active, Archived, Quarantined, Deprecated, #[serde(other)] Unknown }
// PypiVersion gains: pub deprecation: Option<Arc<deps_core::Deprecation>>,
```

Mapping (each an exhaustive `match`):

| Source | Result |
|--------|--------|
| NuGet deprecation object | `Deprecation { reason: reason-text(reasons) + message (sanitized downstream), replacement: alternate_package.id if non-empty }`; empty `reasons` and no message -> bare `Deprecation` |
| Dart `isDiscontinued == true` | `Deprecation { reason: None, replacement: replacedBy filtered non-empty }`; `false` -> `None` regardless of `replacedBy` |
| PyPI `Deprecated` | `Deprecation { reason: reason, replacement: None }` |
| PyPI `Archived` | `Deprecation { reason: "project archived" (+ ": {reason}"), replacement: None }` |
| PyPI `Active`, `Quarantined`, `Unknown`, absent | `None` |

NuGet reason text is a fixed `&'static str` per variant (e.g. `Legacy` -> "legacy package", `CriticalBugs` -> "critical bugs", `Other`/`Unknown` -> none); multiple reasons are joined deterministically in declared order.

### Migrations
None (in-memory types; `NuGetVersion`, `DartVersion`, `PypiVersion` are `#[non_exhaustive]`, so new fields are non-breaking for downstream crates; constructors keep working and default the field to `None`).

## 4. API Design

No LSP surface changes. Existing outputs gain findings:

| Surface | Change |
|---------|--------|
| `textDocument/publishDiagnostics` / pull diagnostics | `DiagnosticKind::Deprecated`, code `deprecated`, now also for NuGet/Dart/PyPI |
| `textDocument/hover` | `### Deprecated` section (generic hover path) |
| `textDocument/codeAction` | `Replace with X` QUICKFIX for NuGet and Dart when a structured replacement exists |
| `deps-cli check` (text/SARIF/JSON) | Same findings through the shared engine |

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
- Typosquatting: replacement only from `alternatePackage.id` / `replacedBy`; `validate_package_name` gate; edit limited to the guarded name span. PyPI offers no action. Free-text `message`/`reason` is never parsed for names.
- Alternate feeds: NuGet private feeds' registration pages are trusted only within their `TrustedPrefix`; a private feed may legitimately mark packages deprecated, so the finding is shown, but its replacement rewrite is the feed's claim, equal in trust to the feed's version data. [NEEDS CLARIFICATION: restrict the rename quick fix to public nuget.org via `source_is_public_registry_content`?]

## 7. Testing Strategy

| Level | Framework | What to Test | Coverage Target |
|-------|-----------|-------------|-----------------|
| Unit (wire parsing) | `#[test]` + fixtures | NuGet catalogEntry with/without deprecation, each reason, unknown reason, missing/empty alternatePackage; Dart discontinued with/without replacedBy, `false` + replacedBy; PyPI each status, unknown status, missing key, reason present/absent | every branch of each mapping |
| Unit (version types) | `#[test]` | `Version::deprecation()` accessor per crate; `Arc` sharing; constructors default `None` | all three crates |
| Registry integration | `mockito` | end-to-end `get_versions` returns versions carrying the finding; NuGet registration failure degrades (FR-009); freshness-disabled NuGet still detects (FR-011) | each crate |
| Engine | existing `fetch.rs` pattern (`fetch_result_carries_deprecation_from_resolved_pick`) | resolved pick of each new version type populates `FetchResult::deprecations` | 3 cases |
| LSP/diagnostics | insta snapshots + unit | diagnostic text, severity override, suppression (`suppress`, `ignore`), hover section, replace action presence/absence (incl. invalid name, name-span mismatch, case difference) | per ecosystem |
| Property | `proptest` (already in workspace if present; otherwise skip) | arbitrary reason/message/replacement strings never produce a rename unless structured+valid | 1 property |
| Live (Registry Integration Gate) | real `deps-lsp`/`deps-cli`, `.local/testing/debug/session-<agent>.log` | `Microsoft.Azure.ServiceBus`, `pedantic`, `js`, a PEP 792 deprecated and archived project, active controls; request count unchanged in debug log | SC-001..SC-004 |
| Feature matrix | `cargo hack --each-feature` as in `ci.yml` | each ecosystem crate feature on/off | CI parity |
| Hygiene | CI grep guards | no `assert!(matches!(...))` in new tests | pass |

## 8. Performance Considerations

- Dart/PyPI: two extra serde fields on already-fetched bodies; one `Arc` allocation per response.
- NuGet: no added request in the default config. With freshness disabled the registration walk now runs (D3), bounded to the recent-version window; `HttpCache` revalidates, so on the per-keystroke completion path this adds one concurrent conditional request that `tokio::join!` already overlaps with the flat-container fetch. Mitigation if measured as a regression: skip the walk on the completion path via the typed `RegistrationNeeds::Skip`. [NEEDS CLARIFICATION: measure completion latency with freshness disabled.]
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
| Replace quick fix leaves an invalid version requirement | med | high | Open Question; same as Composer today; document in hover/book or rewrite version in a follow-up |
| Freshness-off completion latency (D3) | low | low | `RegistrationNeeds::Skip` on completion path |
| Private-feed deprecation claims | low | low | sanitization; optional public-only rename gate (Open Question) |
| Dart `isDiscontinued` is package-level but pub also has `isUnlisted` | low | low | ignore unlisted; no signal |
| Version-list truncation hides deprecation for NuGet old versions | low | med | accepted; matches 011 "resolved pick" semantics |
| PyPI `quarantined` ignored | med | low | explicit follow-up issue, not silently dropped |

Carried open questions: see [[spec#9. Open Questions]] (issue number, `archived` semantics, `quarantined`, freshness-off NuGet, version rewrite on replace, PEP 792 reason key, NuGet reason values, deps.dev field names, private-feed rename gate, completion latency).

## 12. Contracts

| Item | Preconditions | Postconditions | Undefined behaviour |
|------|---------------|----------------|---------------------|
| `NuGetVersion::deprecation()` / `Version::deprecation` impl | version came from `get_versions_with` | `Some` iff its registration catalogEntry carried a deprecation object; `replacement` is `Some` only from non-empty `alternatePackage.id`; never derived from `message` | version not covered by the registration window: result is `None`, not an error |
| NuGet `accumulate_catalog_entries` (extended) | entries from a `TrustedPrefix`-validated page | records `published`, `unlisted`, and per-version `Deprecation` in the enrichment; a malformed `deprecation` object yields no finding for that entry and does not abort the walk | duplicate version strings across pages: last write wins (existing behavior) |
| `get_versions_with` (NuGet, changed gating) | resolvable service index | version list returned on flat-container success regardless of registration outcome; deprecation attached when registration succeeds | feed without `RegistrationsBaseUrl`: no deprecation, no error |
| `parse_versions_response` (Dart) | body parses under `parse_json_checked` | all returned `DartVersion`s share one `Option<Arc<Deprecation>>`; `Some` iff `isDiscontinued == true`; `replacement` non-empty `replacedBy` only | `replacedBy` with `isDiscontinued == false`: ignored |
| PyPI simple response parsing (extended) | PEP 691 JSON body | `Some` iff status is `Deprecated` or `Archived`; `Quarantined`, `Active`, `Unknown`, absent -> `None`; `replacement` always `None` | status string outside the known set: treated as `Unknown` |
| `NuGetFormatter`/`DartFormatter::supports_package_rename` | none | returns `true`; the shared gate still requires `validate_package_name` and the name-span guard before any edit | n/a |
| `PypiFormatter::supports_package_rename` | none | remains `false`; no `Replace with` action can be produced for PyPI | n/a |
| `DartFormatter::deprecated_message` / `deprecated_label` | none | returns the "discontinued" wording, static strings | n/a |

## See Also

- [[spec]] — feature specification
- [[tasks]] — implementation tasks (not requested in this run)
- [[MOC-specs]] — all specifications
- [[011-deprecation-replacement-diagnostics/spec|011 spec]] — shipped scope this extends
