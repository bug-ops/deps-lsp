---
aliases:
  - NuGet/Dart/PyPI package deprecation
  - Package deprecation fast-follow
tags:
  - sdd
  - spec
  - enhancement
  - parity-gap
  - deprecation
  - nuget
  - dart
  - pypi
  - priority/p2
created: 2026-12-02
status: shipped
related:
  - "[[constitution]]"
  - "[[011-deprecation-replacement-diagnostics/spec|011 Deprecation/abandoned diagnostics]]"
  - "[[072-deps-dev-gossip-signals/spec|072 deps.dev GOSSIP signals]]"
---

# Feature: Package-level deprecation diagnostics for NuGet, Dart (pub.dev) and PyPI

> [!info] Metadata
> **Author**: continuous-improvement research cycle, 2026-12-02 (finding; unfinished scope of shipped #205 / spec 011)
> **Issue**: #2308 (shipped in PR #2333); extended by #2324 and #2330 (branch `feat/2321-p2-p3-issue-batch`)
> **Branch**: `feat/2321-p2-p3-issue-batch`
> **Type**: enhancement, P2, cross-ecosystem parity gap
> **Clarifications**: all 9 original clarifications resolved 2026-12-02; OQ-2 and CPM single-file scope updated 2026-12-04 (section 9); MOC row updated.

## 1. Overview

### Problem Statement

Spec [[011-deprecation-replacement-diagnostics/spec|011]] (issue #205, PR #435) shipped the package-level deprecation diagnostic, the hover `### Deprecated` section and the Composer "Replace with X" quick fix, but wired only **npm** and **Composer**. Its own FR-007 / SC-001 named NuGet, pub.dev and PyPI. The book (`book/src/cross-ecosystem/version-diagnostics.md`, "Package Deprecation Diagnostics") records them as "fast-follows", and no open issue tracks them (#437 covered only `RemovalStatus` plumbing).

The shared pipeline already works end to end: `Version::deprecation()` returns `Option<&Deprecation>` for the resolved "latest" pick, `FetchResult::deprecations` carries it, `DependencyOutcomes` stores it, and diagnostics, hover and the rename quick fix consume it. The three registries simply never feed it. Live evidence (deps-cli from HEAD `fb27d177`, 2026-12-02):

| Ecosystem | Manifest input | Registry signal on the wire | deps-lsp today |
|-----------|----------------|-----------------------------|----------------|
| NuGet | `<PackageReference Include="Microsoft.Azure.ServiceBus" Version="5.2.0" />` | registration `catalogEntry.deprecation` = `{reasons:["Legacy"], message:"...", alternatePackage:{id:"Azure.Messaging.ServiceBus", range:"*"}}` | silent |
| Dart | `pedantic: ^1.11.0`, `js: ^0.6.0` | `/api/packages/pedantic`: `isDiscontinued: true, replacedBy: "lints"`; `js`: `isDiscontinued: true` | silent |
| PyPI | any project with PEP 792 status | Simple JSON API top-level `"project-status": {"status": "active\|archived\|quarantined\|deprecated"}` | silent |
| Control: Composer | `swiftmailer/swiftmailer` | `abandoned` | `[warning] (deprecated)`, replacement shown |
| Control: npm | `left-pad` | `deprecated` | deprecated warning |

Reference projects: Version Lens 1.30.0 (2026-10-21) shows deprecation for Composer, DotNet, NPM, PNPM and Pub.

### Goal

A dependency on a NuGet, Dart or PyPI package that its registry marks deprecated, discontinued or archived gets the same warning diagnostic, hover `### Deprecated` section and (only where the registry names a structured successor and single-file rename is safe) "Replace with X" quick fix as npm and Composer, with severity from `diagnostics.deprecated_severity` and suppression via `diagnostics.suppress` / `diagnostics.ignore`. A PyPI package whose PEP 792 status is `quarantined` gets a first-class, non-suppressible `Error` diagnostic (`DiagnosticKind::Quarantined`, `"quarantined-package"`), `### Quarantined` hover section, and default `deps-cli check` failure (`Category::Quarantined`), never emitted as `Deprecated` and never offering a replacement rename.

### Out of Scope

- Cargo, Go, Bundler, Maven, Gradle, Swift, Deno, GitHub Actions, GitLab CI and pre-commit: no registry-native package-level signal verified here.
- Transitive dependency deprecation (direct manifest dependencies only, as in 011).
- A "Replace with X" action for any signal that names a successor only in free text (typosquatting rule, see 011 and the book).
- Multi-file NuGet Central Package Management `WorkspaceEdit` rename across `Directory.Packages.props` and every referencing `.csproj`/`.fsproj`/`.vbproj`, `Directory.Build.props` `<ManagePackageVersionsCentrally>` inheritance, and MSBuild `<Import>` evaluation (deferred beyond single-file CPM gating `#2330`).
- Treating PyPI `quarantined` status as a `Deprecation` (it is a malware/security signal handled via `DiagnosticKind::Quarantined` / `Quarantine`, see FR-013 and Open Questions).
- Per-version NuGet deprecation shown for a version other than the resolved latest pick (011 semantics: the finding derives from the resolved pick).
- Surfacing deps.dev `DEPRECATED` findings (evaluated as an alternative in the plan; not implemented here).
- Any change to the yanked/`RemovalStatus` semantics.
- Editing `book/` (only `tech-writer` may; delegated at implementation time).

## 2. User Stories

### US-001: NuGet deprecation warning

AS A .NET developer
I WANT a warning when a `PackageReference` targets a package nuget.org marks deprecated
SO THAT I migrate off packages such as `Microsoft.Azure.ServiceBus`.

**Acceptance criteria:**
```
GIVEN a csproj with <PackageReference Include="Microsoft.Azure.ServiceBus" Version="5.2.0" />
  AND the registration entry of the resolved latest version carries a deprecation object
WHEN diagnostics are requested (LSP or `deps-cli check`)
THEN a warning diagnostic with code "deprecated" is anchored on the dependency
  AND its text includes the sanitized message and "(replacement: Azure.Messaging.ServiceBus)"
```

### US-002: Dart discontinued warning

AS A Flutter/Dart developer
I WANT a warning for `pedantic` and `js`
SO THAT I know the package is discontinued and what replaced it.

**Acceptance criteria:**
```
GIVEN a pubspec.yaml with `pedantic: ^1.11.0`
WHEN diagnostics are requested
THEN a warning diagnostic names the package as discontinued with "(replacement: lints)"
GIVEN `js: ^0.6.0` (isDiscontinued true, no replacedBy)
THEN the warning is emitted with no replacement text and no quick fix
```

### US-003: PyPI project-status warning

AS A Python developer
I WANT a warning when a project's PEP 792 status is `deprecated` or `archived`
SO THAT I stop depending on an unmaintained project.

**Acceptance criteria:**
```
GIVEN a requirement on a project whose Simple API status is "deprecated" (reason "Use X")
WHEN diagnostics are requested
THEN a warning is emitted including the sanitized reason, and no "Replace with" action is offered
GIVEN status "active" or an index that omits project-status
THEN no deprecation diagnostic is emitted
```

### US-004: Replace with a structured successor

AS A developer
I WANT "Replace with X" only when the registry names X in a structured field
SO THAT a free-text message can never rewrite my manifest to an attacker-chosen name.

**Acceptance criteria:**
```
GIVEN Dart replacedBy or NuGet alternatePackage.id on a PackageManagement::Direct manifest naming a valid package name
WHEN code actions are requested on the deprecation diagnostic
THEN a QUICKFIX "Replace with <name>" rewrites only the dependency name range
GIVEN PyPI (no structured successor field), a NuGet/Dart entry without one, or NuGet PackageManagement::Central (CPM)
THEN no single-file replace action is offered (under CPM, hover retains "Suggested replacement: <name>" prose)
```

### US-005: Consistency and control

AS A user running mixed-ecosystem repositories
I WANT identical severity, suppression and hover shape across ecosystems
SO THAT no ecosystem behaves as a special case.

**Acceptance criteria:**
```
GIVEN diagnostics.deprecated_severity = error, or diagnostics.suppress/ignore covering the package
WHEN diagnostics are generated for NuGet, Dart and PyPI manifests
THEN severity and suppression behave exactly as for npm and Composer
```

### US-006: PyPI quarantined project error (`#2324`)

AS A Python developer or CI operator
I WANT a PyPI package marked PEP 792 `quarantined` to fail as a non-suppressible `Error` finding even when it has no published versions
SO THAT removed malware or compromised packages never fail silently or hide behind per-package suppression or fallback indexes.

**Acceptance criteria:**
```
GIVEN a PyPI Simple API response with "project-status": {"status": "quarantined", "reason": "..."} (including "versions": [])
WHEN diagnostics, hover, or `deps-cli check` run
THEN DiagnosticKind::Quarantined ("quarantined-package", Severity::Error) is emitted (never Deprecated) and is immune to diagnostics.suppress / diagnostics.ignore
  AND hover renders a ### Quarantined section with the sanitized reason and no Suggested replacement
  AND default `deps-cli check` (FailOnPolicy::default_categories()) exits with code 1 while `--fail-on vulnerable` or `--fail-on deprecated` ignore it
  AND an earlier chained index hop reporting quarantined is never masked by a subsequent active fallback hop
```

### US-007: NuGet CPM single-file rename gating (`#2330`)

AS A .NET developer using Central Package Management (`Directory.Packages.props`)
I WANT single-file `"Replace with <name>"` quick-fixes suppressed when renaming one manifest alone would desync `Directory.Packages.props` and `.csproj`
SO THAT a deprecation quick-fix never breaks a centrally managed solution.

**Acceptance criteria:**
```
GIVEN a NuGet manifest under PackageManagement::Central (Directory.Packages.props without ManagePackageVersionsCentrally=false, or a project file with local ManagePackageVersionsCentrally=true or inheriting it from ancestor Directory.Packages.props)
WHEN a deprecated package has a valid alternatePackage.id
THEN no single-file "Replace with <name>" code action is offered and CMD_DOT_FOOTER is omitted when rename was the sole quick-fix
  AND hover preserves "Suggested replacement: <name>" prose inside ### Deprecated
  AND toggling ManagePackageVersionsCentrally in Directory.Packages.props triggers workspace/diagnostic/refresh for open project files even on an empty DependencyDiff
```

## 3. Functional Requirements

### FR-001

WHEN the resolved latest version of a NuGet package has a registration `catalogEntry.deprecation` object THE SYSTEM SHALL expose it as a `Deprecation` through `Version::deprecation()` of `NuGetVersion`.

**Priority**: must

### FR-002

WHEN the pub.dev package response has `isDiscontinued: true` THE SYSTEM SHALL expose a `Deprecation` through `Version::deprecation()` of every `DartVersion` of that package.

**Priority**: must

### FR-003

WHEN the PyPI Simple API response carries `project-status.status` of `deprecated` or `archived` THE SYSTEM SHALL expose a `Deprecation` through `Version::deprecation()` of every `PypiVersion` of that project.

**Priority**: must

### FR-004

THE SYSTEM SHALL populate `Deprecation::replacement` only from a structured registry field (NuGet `alternatePackage.id`, Dart `replacedBy`) and never from free-text message or reason content.

**Priority**: must

### FR-005

WHEN a `Deprecation` carries a replacement that passes `EcosystemFormatter::validate_package_name` for NuGet or Dart AND `dep.supports_single_file_rename()` returns `true` THE SYSTEM SHALL offer the existing "Replace with X" quick fix (`supports_package_rename()` overridden to `true` for those two formatters only, gated per declaration by `Dependency::supports_single_file_rename()`).

**Priority**: must

### FR-006

THE SYSTEM SHALL NOT override `supports_package_rename()` for PyPI.

**Priority**: must

### FR-007

WHEN a registry reports no deprecation, a status of `active`, an unknown status value, or omits the field THE SYSTEM SHALL emit no deprecation finding (missing data is never treated as deprecated).

**Priority**: must

### FR-008

THE SYSTEM SHALL map NuGet `reasons` (`Legacy`, `CriticalBugs`, `Other`, unknown values) through a typed enum with an exhaustive match to fixed human-readable text, combined with the sanitized registry `message` when present.

**Priority**: must

### FR-009

WHEN the NuGet feed exposes no `RegistrationsBaseUrl`, or the registration fetch or parse fails, THE SYSTEM SHALL degrade to no deprecation finding and SHALL NOT fail the version list.

**Priority**: must

### FR-010

THE SYSTEM SHALL route the three new findings through the existing `FetchResult::deprecations` to `DependencyOutcomes` to `push_deprecation_diagnostic` path, reusing severity, suppression, sanitization, yanked-suppression, hover section and CLI/SARIF output without new diagnostic kinds.

**Priority**: must

### FR-011

THE SYSTEM SHALL keep NuGet deprecation detection independent of the freshness (cooldown) setting.

**Priority**: should

### FR-012

THE SYSTEM SHALL update the book's "Package Deprecation Diagnostics" ecosystem table (via `tech-writer`) and the testing knowledge base (`coverage.md`, playbooks, `regressions.md`) in the implementing PR.

**Priority**: should

### FR-013: PyPI PEP 792 `quarantined` status (`#2324`)

WHEN a PyPI Simple API response carries `project-status.status` = `"quarantined"` (`Pep792Status::Quarantined`) THE SYSTEM SHALL expose `deps_core::Quarantine { reason }` (`reason` trimmed when non-empty, `None` when absent/whitespace, no `replacement` field) via `Registry::fetch_version_catalog` (`VersionCatalog`) and `Version::quarantine()`, without emitting a `Deprecation`. Project-level quarantine SHALL survive `"versions": []`, `LookupMiss::NoComparableVersions`, `diff.version_changed`, and transient `fetch_failed` via `PackageOutcome::quarantine` -> `FetchResult::quarantines` -> `merge_quarantines_after_fetch` (keyed on `completed_names` = `attempted_names` minus `fetch_failed`) -> `DependencyOutcome::quarantine`, and SHALL clear only when a subsequent completed fetch returns a non-quarantined status such as `"active"`.

On a chained PyPI index (`PypiRegistry::get_catalog_chained`), a hop returning `catalog.quarantine.is_some()` SHALL halt the chain immediately even when `catalog.versions.is_empty()` so later fallback hops cannot mask the quarantine signal. Pre-cache rule `apply_quarantined_rule` (gated by `formatter.can_resolve_source(&dep.source())`) SHALL emit `DiagnosticKind::Quarantined` (`QUARANTINED_DIAGNOSTIC_CODE` = `"quarantined-package"`, `Severity::Error`), orthogonal to `Outdated`, `Yanked`, `Deprecated`, and `CMD_DOT_FOOTER`, and immune to `SuppressedKinds::hides` and `RemovalStatus::Yanked`. Interactive hover (`await_interactive_version_catalog` / `fetch_hover_catalog`) SHALL render `### Quarantined` (`"This package is quarantined by the registry."` + `FieldKind::Prose` reason, no replacement link), and `deps-cli` SHALL map `DiagnosticKind::Quarantined` to `Category::Quarantined` (`"quarantined"`), include `Category::Quarantined` in `FailOnPolicy::default_categories()`, and emit SARIF rule id `"quarantined-package"`.

**Priority**: must

Change record: [[107-nuget-dart-pypi-package-deprecation/changes/archive/2026-12-04-quarantine-and-cpm-rename-gating|delta, 2026-12-04]].

### FR-014: NuGet CPM single-file rename gating (`#2330`)

THE SYSTEM SHALL provide `Dependency::supports_single_file_rename(&self) -> bool` (default `true`), checked alongside `formatter.supports_package_rename()` in `offered_replacement_name`, and track `PackageManagement { Direct, Central }` on `NuGetDependency`:
- `packages.config` → `PackageManagement::Direct`;
- `Directory.Packages.props` → `PackageManagement::Direct` when `<ManagePackageVersionsCentrally>` parses as `false`, else `PackageManagement::Central`;
- Project files (`.csproj`/`.fsproj`/`.vbproj`) → local `<ManagePackageVersionsCentrally>` (`true` → `Central`, `false` → `Direct`) overrides nearest ancestor `Directory.Packages.props` (`CpmCache` over `MtimeFileCache<Option<bool>>` up to `config_ancestors`, `Some(true)` → `Central`, else `Direct`; non-`file:` URIs inspect only the local property without disk probing).

WHEN `!dep.supports_single_file_rename()` (`PackageManagement::Central`), `offered_replacement_name` SHALL return `None` (suppressing `"Replace with <name>"` quick-fixes and omitting `CMD_DOT_FOOTER` when rename was the sole quick-fix via `code_actions_offered`), while hover SHALL preserve `"Suggested replacement: <name>"` prose inside `### Deprecated`. `NuGetEcosystem::watched_configs()` SHALL watch `"Directory.Packages.props"` (`WatchedConfigEffect::RewritesRequirements`, `ConfigReach::Subtree`) so edits trigger `commit_parsed_document` replacement of `DocumentState` and `workspace/diagnostic/refresh` on open project documents even when `DependencyDiff` is empty.

**Priority**: must

Change record: [[107-nuget-dart-pypi-package-deprecation/changes/archive/2026-12-04-quarantine-and-cpm-rename-gating|delta, 2026-12-04]].

## 4. Non-Functional Requirements

### NFR-PERF-001

Dart and PyPI detection SHALL add zero HTTP requests: both fields come from the response already fetched for the version list.

### NFR-PERF-002

NuGet detection SHALL add no request beyond the registration-index walk already performed for publish times; with the default (freshness enabled) configuration the added request count is zero. With freshness disabled the cost is at most the existing bounded walk (`MAX_EXTERNAL_PAGE_FETCHES`). See Open Questions.

### NFR-SEC-001

Registry-supplied `message`, `reason` and replacement text SHALL pass the existing sanitizers (`sanitize_advisory_text_for_diagnostic`, `sanitize_and_truncate_for_diagnostic`); `Quarantine::reason` SHALL pass `sanitize_advisory_text_for_diagnostic` in diagnostics and `FieldKind::Prose` sanitization in hover (with no `replacement` field). Parsing SHALL use `parse_json_checked` (depth and size limits), and NuGet registration pages SHALL stay inside the `TrustedPrefix` (#795 S2).

### NFR-SEC-002

The replacement name SHALL be validated by `validate_package_name` before being offered, the edit SHALL apply only where the name-span guard in `build_replacement_action` matches the declared name, and NuGet CPM declarations (`!dep.supports_single_file_rename()`) SHALL never emit a single-file rename edit.

### NFR-USE-001

Hover, diagnostic wording and severity SHALL match npm/Composer; native wording differences (Composer "abandoned") are limited to `deprecated_message()` / `deprecated_label()` overrides.

### NFR-REL-001

A malformed deprecation payload (wrong JSON type, empty strings, unknown enum values) SHALL degrade to "no finding" or a bare `Deprecation`, never an error or panic.

### NFR-MNT-001

All new status enums (`Pep792Status { Active, Archived, Deprecated, Quarantined }`, `PackageManagement { Direct, Central }`) SHALL be exhaustive (no `#[non_exhaustive]`, no catch-all arm that hides a new variant) except wire-facing enums that must map unknown server values; those (`NuGetDeprecationReason`, private `WireProjectStatus`) use `#[serde(other)]` into an explicit `Unknown` variant that is matched explicitly.

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| `Deprecation` (existing) | Package-level payload shared by all ecosystems | `reason: Option<String>`, `replacement: Option<String>` |
| `Quarantine` (`deps_core::Quarantine`) | Package-level quarantine payload (no replacement) | `reason: Option<String>` |
| `VersionCatalog` (`deps_core::VersionCatalog`) | Version list plus project-level status signals surviving empty `versions` | `versions: Vec<Box<dyn Version>>`, `quarantine: Option<Quarantine>`, `deprecation: Option<Deprecation>` |
| NuGet deprecation (wire) | `catalogEntry.deprecation` | `reasons[]` (typed enum), `message`, `alternatePackage{id, range}` |
| NuGet CPM state (`PackageManagement`) | Single-file rename gating per `NuGetDependency` | `Direct \| Central`, `<ManagePackageVersionsCentrally>` (`Option<bool>`) |
| Dart status (wire) | top-level package fields | `isDiscontinued`, `replacedBy`, (`isUnlisted` ignored) |
| PyPI project status (wire + domain) | PEP 792 `project-status` (`WireProjectStatus` -> `Pep792Status`) | `Active \| Archived \| Deprecated \| Quarantined` (`Unknown` -> `None`), `reason` |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| NuGet latest version not deprecated but an older one is | No finding (011: derived from the resolved pick) |
| NuGet deprecation present but resolved version outside the walked registration window | No finding (never fabricate) |
| NuGet `alternatePackage.id` fails name validation or is empty | Diagnostic without replacement text, no quick fix |
| NuGet `alternatePackage.range` present | Ignored for the name rewrite; see Open Questions on the version attribute |
| Dart `isDiscontinued` true, `replacedBy` absent or empty | Warning, no replacement, no action |
| Dart `isDiscontinued` false but `replacedBy` set | No finding |
| PyPI status `quarantined` | No `Deprecation` finding; emits `DiagnosticKind::Quarantined` (`"quarantined-package"`, `Severity::Error`) and `### Quarantined` hover section, failing default `deps-cli check`; survives `"versions": []`, `NoComparableVersions`, `version_changed`, transient `fetch_failed`, per-package suppression, `RemovalStatus::Yanked`, and chained index hops; cleared on `"active"` re-fetch |
| NuGet Central Package Management (`PackageManagement::Central`) | `"Replace with <name>"` quick-fix suppressed and `CMD_DOT_FOOTER` omitted; hover preserves `"Suggested replacement: <name>"` prose; `Directory.Packages.props` watch refreshes open projects even on empty diff |
| PyPI status `archived`, no reason | Warning with generic text "project archived" |
| PyPI private/alternate index without PEP 792 | No finding |
| Replacement is itself deprecated | Next refresh flags it (as 011) |
| Registry unreachable / offline | Existing degradation; no deprecation data, no error |
| Dependency also has a yanked/retracted in-use version | Existing yanked-suppression rules apply unchanged (011, #437); Dart `retracted` and PyPI yank are hard yanks and still show |
| Declared name case differs (NuGet IDs are case-insensitive) | Replacement edit still guarded by the literal name-span check |
| `diagnostics.suppress` / `ignore` covers the package | No diagnostic, hover section follows existing suppression rules |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Live agreement with registry state for NuGet (`Microsoft.Azure.ServiceBus`), Dart (`pedantic`, `js`), PyPI (a `deprecated`/`archived` project) | 100% diagnostic present; active controls silent |
| SC-002 | Replace action offered iff structured successor present and single-file rename safe | 100% (NuGet `PackageManagement::Direct` with `alternatePackage`, Dart `replacedBy`); 0 for PyPI and NuGet `PackageManagement::Central` |
| SC-003 | Additional HTTP requests per document, default config | 0 for all three ecosystems (measured via debug log) |
| SC-004 | Cross-ecosystem check: severity, suppression, hover shape identical across npm, Composer, NuGet, Dart, PyPI | Verified in a live session and recorded in `coverage.md` |
| SC-005 | No regression in yanked/retracted diagnostics for the three ecosystems | Existing tests green, no snapshot changes outside new cases |
| SC-006 | PyPI PEP 792 `quarantined` (`#2324`) | Emits `DiagnosticKind::Quarantined` (`"quarantined-package"`, `Severity::Error`), `### Quarantined` hover, SARIF rule `"quarantined-package"`, and fails default `deps-cli check` / `--fail-on quarantined` (exit 1) while ignored by `--fail-on vulnerable`/`--fail-on deprecated`; survives `"versions": []`, `NoComparableVersions`, `SuppressedKinds::ALL`, `Yanked`, `version_changed`, transient `fetch_failed`, and chained index hops; clears on `"active"` re-fetch |
| SC-007 | NuGet CPM single-file rename gating (`#2330`) | `PackageManagement::Central` (`Directory.Packages.props` without `false`, `.csproj` with local `true` or inheriting ancestor `Directory.Packages.props` `true`) suppresses `"Replace with X"` quick-fix and `CMD_DOT_FOOTER` while retaining `"Suggested replacement: X"` hover prose; `PackageManagement::Direct` offers rename; watched `Directory.Packages.props` triggers `workspace/diagnostic/refresh` on open `.csproj` even on empty diff |

Change record: [[107-nuget-dart-pypi-package-deprecation/changes/archive/2026-12-04-quarantine-and-cpm-rename-gating|delta, 2026-12-04]] (`#2324`, `#2330`).

## 8. Agent Boundaries

### Always (without asking)
- Extend `deps-core`'s `Deprecation` path; do not add per-crate diagnostic code.
- Run `.claude/rules/branching.md` checks plus `cargo hack --each-feature` and the CI hygiene guards before commit.
- Live-verify each registry against the real endpoint (Registry Integration Gate).

### Ask First
- Changing the `Deprecation` or `Quarantine` struct shape or `Version` / `Registry` traits.
- Adding a dependency.
- Adding any deps.dev consumption (third-party egress).
- Widening NuGet CPM rename to cross-file `WorkspaceEdit` or `Directory.Build.props` inheritance.

### Never
- Derive a replacement from free text.
- Emit a finding when the registry gave no signal.
- Edit `book/` or `specs/MOC-specs.md` outside the assigned roles.
- Touch `crates/deps-zed`.

## 9. Open Questions

> [!success] All clarifications resolved (2026-12-02; OQ-2 and #2330 CPM scope updated 2026-12-04)
> Each default proposed by the architect was approved by the user. No `[NEEDS CLARIFICATION]` item remains.

| # | Topic | Decision |
|---|-------|----------|
| 1 | PyPI `archived` | A deprecation warning (severity `diagnostics.deprecated_severity`) with reason "project archived" (plus ": <reason>" when given) |
| 2 | PyPI `quarantined` | User-approved `S3`/`L1` (`#2324`, implemented on `feat/2321-p2-p3-issue-batch`): first-class, non-suppressible `Error` finding (`DiagnosticKind::Quarantined`, `"quarantined-package"`), `deps_core::Quarantine { reason }` (no `replacement`), `### Quarantined` hover section, and `Category::Quarantined` (`"quarantined"`) in `FailOnPolicy::default_categories()` (surviving `"versions": []`, `NoComparableVersions`, `version_changed`, transient `fetch_failed`, and chained index hops; cleared on `"active"` re-fetch) |
| 3 | NuGet with freshness disabled | The registration walk is decoupled from freshness (plan D3, typed `RegistrationNeeds`), so detection is independent of the cooldown setting |
| 4 | Version after "Replace with X" | The package name only is rewritten (Composer parity); the version requirement is unchanged |
| 5 | PEP 792 reason key | Verified live before implementation; the observed key is used; when it is absent, the reason is `None` |
| 6 | NuGet `reasons[]` values | Verified live; the typed enum with an explicit `Unknown` absorbs any other value |
| 7 | deps.dev `isDeprecated` / `deprecatedReason` | Not pursued (plan D6); native registry signals only |
| 8 | Replacement for private NuGet feeds | Offered only for public nuget.org feeds (via `source_is_public_registry_content`); a private feed yields a `Deprecation` without a replacement (plan section 6) |
| 9 | Completion latency with freshness disabled | Measured by the tester; on a regression, `RegistrationNeeds::Skip` on the completion path (plan section 8) |
| 10 | NuGet CPM package rename scope (`#2330`) | User-approved single-file gating (`PackageManagement::Central` / `Dependency::supports_single_file_rename()`) suppressing single-file rename quick-fixes under CPM while keeping `"Suggested replacement: <name>"` hover prose and watching `Directory.Packages.props`; multi-file `WorkspaceEdit`, `Directory.Build.props` inheritance, and `<Import>` evaluation remain deferred |

## 10. See Also

- [[constitution]] — project principles
- [[MOC-specs]] — all specifications
- [[011-deprecation-replacement-diagnostics/spec|011 spec]] — shipped npm/Composer scope, typosquatting rule
- [[072-deps-dev-gossip-signals/spec|072 spec]] — existing deps.dev gate
- [[plan]] — technical plan for this spec
- [[107-nuget-dart-pypi-package-deprecation/changes/archive/2026-12-04-quarantine-and-cpm-rename-gating|2026-12-04 delta]] — PyPI PEP 792 `quarantined` (`#2324`) and NuGet CPM single-file rename gating (`#2330`)
- `crates/deps-core/src/registry.rs` — `Deprecation`, `Version::deprecation()`
- `crates/deps-core/src/lsp_helpers/code_actions.rs` — `offered_replacement_name`, `build_replacement_action`
- `crates/deps-composer/src/registry.rs` — `deprecation_from_abandoned` (reference implementation)
- `book/src/cross-ecosystem/version-diagnostics.md` — "Package Deprecation Diagnostics"
