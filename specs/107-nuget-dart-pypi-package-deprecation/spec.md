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
status: draft
related:
  - "[[constitution]]"
  - "[[011-deprecation-replacement-diagnostics/spec|011 Deprecation/abandoned diagnostics]]"
  - "[[072-deps-dev-gossip-signals/spec|072 deps.dev GOSSIP signals]]"
---

# Feature: Package-level deprecation diagnostics for NuGet, Dart (pub.dev) and PyPI

> [!info] Metadata
> **Author**: continuous-improvement research cycle, 2026-12-02 (finding; unfinished scope of shipped #205 / spec 011)
> **Issue**: #2308
> **Branch**: suggested `feat/2308-nuget-dart-pypi-deprecation`
> **Type**: enhancement, P2, cross-ecosystem parity gap
> **Clarifications**: all 9 resolved 2026-12-02 (section 9); MOC row added.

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

A dependency on a NuGet, Dart or PyPI package that its registry marks deprecated, discontinued or archived gets the same warning diagnostic, hover `### Deprecated` section and (only where the registry names a structured successor) "Replace with X" quick fix as npm and Composer, with severity from `diagnostics.deprecated_severity` and suppression via `diagnostics.suppress` / `diagnostics.ignore`.

### Out of Scope

- Cargo, Go, Bundler, Maven, Gradle, Swift, Deno, GitHub Actions, GitLab CI and pre-commit: no registry-native package-level signal verified here.
- Transitive dependency deprecation (direct manifest dependencies only, as in 011).
- A "Replace with X" action for any signal that names a successor only in free text (typosquatting rule, see 011 and the book).
- PyPI `quarantined` status as a deprecation (it is a malware/security signal, see Open Questions).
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
GIVEN NuGet alternatePackage.id or Dart replacedBy naming a valid package name
WHEN code actions are requested on the deprecation diagnostic
THEN a QUICKFIX "Replace with <name>" rewrites only the dependency name range
GIVEN PyPI (no structured successor field) or a NuGet/Dart entry without one
THEN no replace action is offered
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

WHEN a `Deprecation` carries a replacement that passes `EcosystemFormatter::validate_package_name` for NuGet or Dart THE SYSTEM SHALL offer the existing "Replace with X" quick fix, by overriding `supports_package_rename()` to `true` for those two formatters only.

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

## 4. Non-Functional Requirements

### NFR-PERF-001

Dart and PyPI detection SHALL add zero HTTP requests: both fields come from the response already fetched for the version list.

### NFR-PERF-002

NuGet detection SHALL add no request beyond the registration-index walk already performed for publish times; with the default (freshness enabled) configuration the added request count is zero. With freshness disabled the cost is at most the existing bounded walk (`MAX_EXTERNAL_PAGE_FETCHES`). See Open Questions.

### NFR-SEC-001

Registry-supplied `message`, `reason` and replacement text SHALL pass the existing sanitizers (`sanitize_advisory_text_for_diagnostic`, `sanitize_and_truncate_for_diagnostic`); parsing SHALL use `parse_json_checked` (depth and size limits), and NuGet registration pages SHALL stay inside the `TrustedPrefix` (#795 S2).

### NFR-SEC-002

The replacement name SHALL be validated by `validate_package_name` before being offered, and the edit SHALL apply only where the name-span guard in `build_replacement_action` matches the declared name.

### NFR-USE-001

Hover, diagnostic wording and severity SHALL match npm/Composer; native wording differences (Composer "abandoned") are limited to `deprecated_message()` / `deprecated_label()` overrides.

### NFR-REL-001

A malformed deprecation payload (wrong JSON type, empty strings, unknown enum values) SHALL degrade to "no finding" or a bare `Deprecation`, never an error or panic.

### NFR-MNT-001

All new status enums SHALL be exhaustive (no `#[non_exhaustive]`, no catch-all arm that hides a new variant) except wire-facing enums that must map unknown server values; those use `#[serde(other)]` into an explicit `Unknown` variant that is matched explicitly.

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| `Deprecation` (existing) | Package-level payload shared by all ecosystems | `reason: Option<String>`, `replacement: Option<String>` |
| NuGet deprecation (wire) | `catalogEntry.deprecation` | `reasons[]` (typed enum), `message`, `alternatePackage{id, range}` |
| Dart status (wire) | top-level package fields | `isDiscontinued`, `replacedBy`, (`isUnlisted` ignored) |
| PyPI project status (wire) | PEP 792 `project-status` | `status` (typed enum: active, archived, quarantined, deprecated, unknown), `reason` |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| NuGet latest version not deprecated but an older one is | No finding (011: derived from the resolved pick) |
| NuGet deprecation present but resolved version outside the walked registration window | No finding (never fabricate) |
| NuGet `alternatePackage.id` fails name validation or is empty | Diagnostic without replacement text, no quick fix |
| NuGet `alternatePackage.range` present | Ignored for the name rewrite; see Open Questions on the version attribute |
| Dart `isDiscontinued` true, `replacedBy` absent or empty | Warning, no replacement, no action |
| Dart `isDiscontinued` false but `replacedBy` set | No finding |
| PyPI status `quarantined` | No deprecation finding (security signal, separate scope) |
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
| SC-002 | Replace action offered iff structured successor present | 100% (NuGet alternatePackage, Dart replacedBy); 0 for PyPI |
| SC-003 | Additional HTTP requests per document, default config | 0 for all three ecosystems (measured via debug log) |
| SC-004 | Cross-ecosystem check: severity, suppression, hover shape identical across npm, Composer, NuGet, Dart, PyPI | Verified in a live session and recorded in `coverage.md` |
| SC-005 | No regression in yanked/retracted diagnostics for the three ecosystems | Existing tests green, no snapshot changes outside new cases |

## 8. Agent Boundaries

### Always (without asking)
- Extend `deps-core`'s `Deprecation` path; do not add per-crate diagnostic code.
- Run `.claude/rules/branching.md` checks plus `cargo hack --each-feature` and the CI hygiene guards before commit.
- Live-verify each registry against the real endpoint (Registry Integration Gate).

### Ask First
- Changing the `Deprecation` struct shape or `Version` trait.
- Adding a dependency.
- Adding any deps.dev consumption (third-party egress).
- Mapping PyPI `quarantined` to anything.

### Never
- Derive a replacement from free text.
- Emit a finding when the registry gave no signal.
- Edit `book/` or `specs/MOC-specs.md` outside the assigned roles.
- Touch `crates/deps-zed`.

## 9. Open Questions

> [!success] All clarifications resolved (2026-12-02)
> Each default proposed by the architect was approved by the user. No `[NEEDS CLARIFICATION]` item remains.

| # | Topic | Decision |
|---|-------|----------|
| 1 | PyPI `archived` | A deprecation warning (severity `diagnostics.deprecated_severity`) with reason "project archived" (plus ": <reason>" when given) |
| 2 | PyPI `quarantined` | No finding in this work; a separate follow-up issue (security, P3) |
| 3 | NuGet with freshness disabled | The registration walk is decoupled from freshness (plan D3, typed `RegistrationNeeds`), so detection is independent of the cooldown setting |
| 4 | Version after "Replace with X" | The package name only is rewritten (Composer parity); the version requirement is unchanged |
| 5 | PEP 792 reason key | Verified live before implementation; the observed key is used; when it is absent, the reason is `None` |
| 6 | NuGet `reasons[]` values | Verified live; the typed enum with an explicit `Unknown` absorbs any other value |
| 7 | deps.dev `isDeprecated` / `deprecatedReason` | Not pursued (plan D6); native registry signals only |
| 8 | Replacement for private NuGet feeds | Offered only for public nuget.org feeds (via `source_is_public_registry_content`); a private feed yields a `Deprecation` without a replacement (plan section 6) |
| 9 | Completion latency with freshness disabled | Measured by the tester; on a regression, `RegistrationNeeds::Skip` on the completion path (plan section 8) |

## 10. See Also

- [[constitution]] — project principles
- [[MOC-specs]] — all specifications
- [[011-deprecation-replacement-diagnostics/spec|011 spec]] — shipped npm/Composer scope, typosquatting rule
- [[072-deps-dev-gossip-signals/spec|072 spec]] — existing deps.dev gate
- [[plan]] — technical plan for this spec
- `crates/deps-core/src/registry.rs` — `Deprecation`, `Version::deprecation()`
- `crates/deps-core/src/lsp_helpers/code_actions.rs` — `offered_replacement_name`, `build_replacement_action`
- `crates/deps-composer/src/registry.rs` — `deprecation_from_abandoned` (reference implementation)
- `book/src/cross-ecosystem/version-diagnostics.md` — "Package Deprecation Diagnostics"
