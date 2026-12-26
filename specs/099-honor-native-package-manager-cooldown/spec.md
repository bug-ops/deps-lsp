---
aliases:
  - Honor native package-manager cooldown
  - Native release-age gate
tags:
  - sdd
  - spec
  - research
  - parity
  - cross-ecosystem
  - ecosystem/cargo
  - ecosystem/npm
  - ecosystem/pypi
  - deps-core
  - priority/p3
created: 2026-11-09
status: shipped
related:
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[004-release-freshness-signal/spec|004 Release freshness signal]]"
  - "[[020-freshness-cooldown-diagnostics-blind/spec|020 Freshness cooldown diagnostics]]"
  - "[[075-cli-update-cooldown-fallback/spec|075 CLI update cooldown fallback]]"
  - "[[076-cli-update-cooldown-fallback-no-lockfile/spec|076 CLI update cooldown fallback, no lockfile]]"
  - "[[072-deps-dev-gossip-signals/spec|072 deps.dev GOSSIP signals]]"
  - "[[094-lsp-per-package-diagnostic-suppression/spec|094 Per-package diagnostic suppression]]"
  - "[[102-installer-level-cooldown-dart-swift/spec|102 Installer-level cooldown, Dart and Swift]]"
---

# Feature: Honor the project's native package-manager release-age configuration

> [!info] Metadata
> **Author**: sdd (research/parity finding, live evidence 2026-11-09, HEAD 971ae08ae)
> **Type / priority**: research / parity (enhancement), P3, cross-ecosystem (`deps-core`, `deps-cargo`, `deps-npm`, `deps-pypi`, `deps-cli`)
> **Issue**: #1982 (labels `enhancement`, `research`, `P3`, `cross-ecosystem`)
> **Related issues**: #1569 (open, P4: installer-level cooldown for auto-following ecosystems), #1964 (untrusted-repository config must not hide advisories)
> **Phase**: Phases 1 to 4 implemented (Cargo PR #2043; npm, pnpm, Bun and uv PR #2055; Yarn, uv index-level and advisory tests PR #2068). Eligible version under a held latest (#2190, #2191): implemented, PR #2205. Open `[NEEDS CLARIFICATION]`: 1 (item 8, only for Maven, Gradle, NuGet, Composer, Bundler and Go; items 1 to 7 resolved below, Dart and Swift verified in spec 102).

> [!abstract]
> deps-lsp's freshness signal (hover "recently published" callout, diagnostics, update code actions, `deps-cli update` fallback) is driven only by `freshness.cooldown_secs` (default 3 days). Since 2025-2026 every major package manager ships its own release-age gate (Cargo `min-publish-age`, npm `min-release-age`, pnpm `minimumReleaseAge`, Yarn `npmMinimalAgeGate`, Bun `minimumReleaseAge`, uv `exclude-newer`), but deps-lsp never reads them. The editor can therefore recommend a version the project's own resolver will refuse. This spec makes the native window an input to the effective freshness window, explains the reason in the UI, and keeps the untrusted-repository threat model intact: a native window may delay a recommended upgrade, but never hides a vulnerability diagnostic.

## 1. Overview

### Problem Statement

Live evidence (2026-11-09, `./target/debug/deps-lsp` driven through `.local/testing/lsp_test.py`):

- Scratch project with `Cargo.toml` `rmcp = "=3.8.0"` and `.cargo/config.toml` containing `[registry] global-min-publish-age = "7 days"`.
- rmcp 3.9.0 was published 2026-11-05, about 3.9 days earlier, inside the 7-day window. Cargo 1.100 or newer with `incompatible-publish-age = "deny"` (the default) ignores it.
- deps-lsp output: hover `Latest: 3.9.0 (published 3 days ago)` with no cooldown caveat; diagnostic `Newer version available: 3.9.0`; code action `Update to 3.9.0 (fixes RUSTSEC-2026-0462)` with edit `=3.9.0`.
- This particular case is a security-fix update, which deps-lsp deliberately exempts from its own cooldown ([[075-cli-update-cooldown-fallback/spec|075]]). The finding is that the project's configured window is not consulted at all: a search of `crates/` and `book/` finds no reader of publish-age, release-age, `exclude-newer`, `minimumReleaseAge` or `npmMinimalAgeGate` (only an unrelated `hover.rs` doc comment mentions publish-age).
- Cargo's `deny` does not exempt security fixes (the user must set an env override), so a silent mismatch between the editor recommendation and what `cargo update` accepts is possible.

Native gates in scope, as reported by the research finding (units and versions marked below are not yet verified against primary docs, see section 9):

| Tool | Setting | Location | Unit / format | Per-package exemption |
|------|---------|----------|---------------|-----------------------|
| Cargo (Rust 1.100, stable 2026-11-12; cargo#17335 merged 2026-08-28; RFC 3923) | `[registry] global-min-publish-age`, `[registries.<name>] min-publish-age`, `[resolver] incompatible-publish-age = "deny"\|"allow"` | `.cargo/config.toml` (hierarchical) and env `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE`, `CARGO_REGISTRIES_<NAME>_MIN_PUBLISH_AGE`, `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE` | seconds, minutes, hours, days, weeks, months; default `"0"` (opt-in) | none reported |
| npm >= 11.10.0 | `min-release-age` (`before` wins if both are set) | `.npmrc` | number of days | `min-release-age-exclude` (names/globs, newer npm) |
| pnpm | `minimumReleaseAge`, `minimumReleaseAgeStrict` | `pnpm-workspace.yaml` (not `.npmrc`) | minutes (believed), pnpm 11 default 1440 (believed) | `minimumReleaseAgeExclude` |
| Yarn >= 4.10 | `npmMinimalAgeGate` | `.yarnrc.yml` | unverified | `npmPreapprovedPackages` |
| Bun >= 1.3 | `[install] minimumReleaseAge` | `bunfig.toml` | seconds (believed) | unverified |
| uv | `exclude-newer` | `pyproject.toml` `[tool.uv]` or `uv.toml` | RFC 3339 timestamp, friendly duration (`"1 week"`), or ISO 8601 duration (`"P7D"`); compares artifact upload time | `exclude-newer-package` per-package map; `false` exempts a package |

Cargo's gate does not apply to `cargo install`, git or path dependencies, or registries without publish-time data. Versions already in `Cargo.lock` stay eligible under `deny`; resolution fails if no eligible version remains.

### Goal

When a project declares a native release-age window, deps-lsp and deps-cli use it as the effective freshness window for that ecosystem and manifest scope, so no recommendation, diagnostic, or edit proposes a version the project's own tool will reject, and the UI says why.

### Out of Scope

- Writing or editing native cooldown configuration (no code action that sets `min-publish-age` and the like).
- Rewriting manifests to pin around the window (rejected for the same reasons as [[076-cli-update-cooldown-fallback-no-lockfile/spec|076]] sections 1 and 8).
- Ecosystems without a verified native gate: Dart, Swift, Maven, Gradle, NuGet, Composer, Bundler, Go, GitHub Actions, GitLab CI/CD. If a later check finds a native gate for one of them, it is a new spec row, not an extension of this one. `[NEEDS CLARIFICATION]` item 8 covers re-verifying this list.
- Installer-level cooldown for auto-following ecosystems (#1569); this spec supplies its answer for Cargo, npm and PyPI/uv only.
- Network calls: no new registry or deps.dev requests; the feature reuses publish times already fetched for the existing freshness signal.
- Editing anything under `crates/deps-zed`.

## 2. User Stories

### US-001: Cargo project with a publish-age gate
AS A Rust developer using Cargo 1.100 or newer with `global-min-publish-age = "7 days"`
I WANT deps-lsp to treat versions younger than 7 days as not yet eligible
SO THAT the editor never offers an update that `cargo update` would refuse.

**Acceptance criteria:**
```
GIVEN .cargo/config.toml with [registry] global-min-publish-age = "7 days"
  AND the newest registry version was published 3 days ago
WHEN the user hovers the dependency or requests code actions
THEN the hover callout says the version is excluded by "cargo registry.global-min-publish-age = 7 days"
  AND no plain "Update to <that version>" action is offered
  AND the newest eligible version is the one proposed (FR-021, FR-023)
```

### US-002: npm and pnpm project with a release-age gate
AS A JavaScript developer using `min-release-age` (npm) or `minimumReleaseAge` (pnpm)
I WANT the same behavior as US-001
SO THAT updates proposed from `package.json` match what my package manager installs.

**Acceptance criteria:**
```
GIVEN .npmrc with min-release-age=7 (or pnpm-workspace.yaml with the equivalent minimumReleaseAge)
  AND the newest version is younger than the window
WHEN diagnostics and code actions are computed
THEN the younger version is treated as inside the cooldown with the native source named
```

### US-003: uv project with exclude-newer
AS A Python developer using uv with `exclude-newer = "1 week"`
I WANT versions uploaded inside the window treated as not yet eligible
SO THAT edits to `pyproject.toml` match what `uv lock` resolves.

**Acceptance criteria:**
```
GIVEN [tool.uv] exclude-newer = "7 days" and a newest release uploaded 2 days ago
WHEN the update action is computed for a dependency
THEN the 2-day-old release is not proposed and the reason names uv exclude-newer
```

### US-004: Per-package exemptions
AS A developer who exempts a package from the gate (npm `min-release-age-exclude`, pnpm `minimumReleaseAgeExclude`, uv `exclude-newer-package`)
I WANT deps-lsp to apply the exemption
SO THAT the editor does not delay a package my tool would install immediately.

### US-005: Advisories stay visible
AS A user (and as a maintainer defending against hostile repositories)
I WANT a native window to never hide a vulnerability diagnostic
SO THAT a repository-controlled config cannot be used to suppress advisories.

**Acceptance criteria:**
```
GIVEN a dependency with a known advisory fixed only in a version inside the native window
WHEN diagnostics are computed
THEN the vulnerability diagnostic is still emitted
  AND the fix action is shown annotated with the native window it falls inside (not removed, not silently offered as plain)
```

### US-006: Opt-out
AS A user who wants the old behavior
I WANT a configuration switch to ignore native windows
SO THAT I can fall back to `freshness.cooldown_secs` only.

## 3. Functional Requirements

Terminology: **native window** is the duration derived from the project's own package-manager config; **effective window** is the duration deps-lsp applies to a given dependency; **source** is the human-readable name of the setting that produced it. `latest` is **held** when a native window (**native hold**) or the freshness cooldown, local or GOSSIP (**freshness hold**), excludes it; the native hold takes precedence in the explanation. The **newest eligible version** (`e`) is the first version, in the registry's newest-first order, that is older than `latest`, newer than the in-use floor (that of the declaration's build flavour where the versions in use name several, #2729), has a known publish time and is cleared by both the freshness cooldown (when enabled) and the native window.

| ID | Requirement | Priority |
|----|------------|----------|
| FR-001 | WHEN an ecosystem's manifest scope declares a native release-age window THE SYSTEM SHALL compute the effective window for each dependency in that scope from the native window and `freshness.cooldown_secs`, using the rule fixed by `[NEEDS CLARIFICATION]` item 3. | must |
| FR-002 | WHEN a version is held THE SYSTEM SHALL NOT write it, except a security-fix target (FR-019); `check`, LSP diagnostics and inlay hints SHALL be judged against the newest eligible version (FR-021, FR-024) and `deps-cli update` SHALL propose it (FR-023). Hover stays advisory. The bulk lens and its command write the newest eligible version in place of a held `latest`, planned exactly as `deps-cli update` plans it (FR-016). | must |
| FR-003 | WHEN a version is excluded by a native window THE SYSTEM SHALL state the source in the hover callout and the diagnostic message, in the form `excluded by <tool> <setting> = <value>`. | must |
| FR-004 | WHEN the native window comes from Cargo THE SYSTEM SHALL read `[registry] global-min-publish-age`, the matching `[registries.<name>] min-publish-age`, and `[resolver] incompatible-publish-age` from the `.cargo/config.toml` hierarchy already used for registry configuration, and SHALL apply the window only when `incompatible-publish-age` resolves to `deny`. | must |
| FR-005 | WHEN a Cargo dependency resolves to a registry without publish-time data, or is a git or path dependency THE SYSTEM SHALL NOT apply a native window to it. | must |
| FR-006 | WHEN a Cargo dependency's version is already recorded in `Cargo.lock` THE SYSTEM SHALL keep that in-use version eligible, matching `deny` semantics. | must |
| FR-007 | WHEN the native window comes from npm THE SYSTEM SHALL read `min-release-age` (days) and `min-release-age-exclude` from the ancestor `.npmrc` chain through the existing bounded reader, and SHALL give `before` precedence over `min-release-age` when both are set. | must |
| FR-008 | WHEN the native window comes from pnpm THE SYSTEM SHALL read `minimumReleaseAge`, `minimumReleaseAgeExclude` and `minimumReleaseAgeStrict` from `pnpm-workspace.yaml`, converting the unit fixed by `[NEEDS CLARIFICATION]` item 1. | should |
| FR-009 | WHEN the native window comes from uv THE SYSTEM SHALL read `exclude-newer` and `exclude-newer-package` from `[tool.uv]` in `pyproject.toml` and from `uv.toml`, accepting RFC 3339 timestamps, friendly durations and ISO 8601 durations, and SHALL honor `exclude-newer-package = false` as an exemption. | should |
| FR-010 | WHEN a duration-normalization or per-package-exemption concern applies to more than one ecosystem THE SYSTEM SHALL implement it once in `deps-core` (a typed native-window value and a typed source label) and SHALL NOT duplicate it per ecosystem crate. | must |
| FR-011 | WHEN a dependency has a known advisory THE SYSTEM SHALL emit the vulnerability diagnostic regardless of any native window, and SHALL NOT let a native window suppress, downgrade or hide it. | must |
| FR-012 | WHEN the only fix for an advisory lies inside a native window THE SYSTEM SHALL still list that fix, annotated with the window it falls inside, and SHALL follow the per-tool semantics fixed by `[NEEDS CLARIFICATION]` item 4 for whether it is offered as an ordinary edit. | must |
| FR-013 | WHERE the user sets the opt-out configuration THE SYSTEM SHALL ignore all native windows and apply only `freshness.cooldown_secs`. | must |
| FR-014 | WHEN a native setting is present but malformed, out of range, or in an unsupported unit THE SYSTEM SHALL ignore that setting, fall back to `freshness.cooldown_secs`, and log one `tracing` warning naming the file and key, without failing the document load. | must |
| FR-015 | WHEN a native config file changes on disk (`.cargo/config.toml`, `.npmrc`, `pnpm-workspace.yaml`, `pyproject.toml`, `uv.toml`) THE SYSTEM SHALL recompute affected documents through the existing watched-file reparse path. | should |
| FR-016 | WHEN `deps-cli update` computes its cooldown fallback THE SYSTEM SHALL apply the same effective window as the LSP for the same manifest, so both interfaces produce identical edits, the "Update N outdated" lens and its command included. | must |
| FR-017 | WHEN the native tool's per-package exemption matches a dependency THE SYSTEM SHALL use only `freshness.cooldown_secs` for that dependency. | should |
| FR-018 | WHEN a version is held THE SYSTEM SHALL NOT write it through the "Update N outdated" lens or its command, and SHALL NOT offer a refactor action "Update to <that version>"; the lens count SHALL include a held dependency only when its newest eligible version is written in its place. A held dependency SHALL be a typed planner outcome that keeps current and target, and its target is never written; an OSV `Flagged` or `Unverified` outcome takes precedence. For refactor actions an unknown publish time counts as eligible, except after a cut publish-date lookup (FR-005 note below), and publish times stored at fetch time are used when the registry's version list lacks them. The lens command SHALL plan from the same inputs as the lens, so it never writes an OSV-flagged or not-yet-verified `latest`. With no window in effect, planned edits and actions are unchanged apart from that OSV rule. | must |
| FR-019 | WHEN a vulnerability fix target is held THE SYSTEM SHALL keep the target unchanged and name the hold in the action title: `inside <source>` for a native hold (wins when both apply), else `published <age> ago, inside the release cooldown` whenever the target's publish time is known (GOSSIP holds included). Only for a GOSSIP hold without a known publish time is the suffix exactly `; inside the release cooldown (deps.dev/GOSSIP)`. | must |
| FR-020 | WHEN `latest` is held THE SYSTEM SHALL NOT offer the unsatisfiable-requirement fix that would write it. | must |
| FR-021 | WHEN `latest` is held and its OSV verdict is `Verified` or `NotApplicable` THE SYSTEM SHALL decide the outdated diagnostic per the FR-021 table below, identically in `deps-cli check` and the LSP for the same data. | must |
| FR-022 | WHEN a diagnostic or an update would name or write `e` THE SYSTEM SHALL verify `e` against OSV on both surfaces, in a verdict map separate from the one for `latest`. With OSV checking on and no verdict round for `e`, `e` counts as unverified. In the LSP the round shares the phase-B deadline and is committed under the same content and generation guard as the `latest` verdicts; a cut round, or an `e` re-picked after the last scan, shows the unverified suffix until the next scan. | must |
| FR-023 | WHEN `latest` is held and `e` exists THE SYSTEM SHALL let `deps-cli update` propose it through the existing fallback pipeline ([[075-cli-update-cooldown-fallback/spec\|075]] and [[076-cli-update-cooldown-fallback-no-lockfile/spec\|076]] guards unchanged, including exit 1 for a flagged or unverified fallback), under a native hold as well as a freshness hold, and under a native hold whether or not the freshness cooldown is enabled. The update reason SHALL name the native window when it caused the hold. Held items that are not written SHALL report current and target in table, JSON and PR body. | must |
| FR-024 | WHEN `latest` is held THE SYSTEM SHALL derive the inlay hint from the FR-021 decision per the FR-024 table below. | must |

### FR-021 decision table

| Case | Result |
|------|--------|
| `e` exists, is newer than the in-use version (lock file or concrete pin), is not admitted by the requirement, and is not OSV `Flagged` | Diagnostic names `e` and says why `latest` is held; suffix `(not yet verified against OSV)` when `e` is `Unverified` |
| `e` is not newer than the in-use version, or is admitted by the requirement, or no eligible version exists | No outdated diagnostic (no `check` finding) |
| Eligibility cannot be determined, the in-use version is unknown, or `e` is `Flagged` | The previous message for the held `latest` |

A `Flagged` or `Unverified` `latest` is unchanged. Vulnerability diagnostics are unaffected (FR-011).

Eligibility cannot be determined when: a range requirement has no lock-file version; an undated entry precedes the answer; the candidate list was cut (128 entries) or ended on an ecosystem-unsafe pick; the in-use floor cannot be located; or `latest` is not in the version list (for example a Go pseudo-version).

> [!note] Ordering limit
> "Newest" is the registry's newest-first list order, not a separate version comparison.

### FR-024 inlay hints

| FR-021 outcome | Inlay hint |
|----------------|------------|
| Diagnostic names `e` | Needs-update hint with `e`; tooltip `<latest> is held: <window>`, plus `not yet verified against OSV` when `e` is `Unverified` |
| No outdated diagnostic | Up to date |
| Previous message (undetermined, unknown in-use version, `e` flagged) | As before |

A `Flagged` or `Unverified` `latest` is unchanged. Hover stays advisory.

The up-to-date hint is shown only when up-to-date hints are enabled. A held `latest` whose `e` is admitted by the requirement but newer than the lock file reads up to date (the FR-021 verdict), while an unheld `latest` in the same lock-behind position reads as needing an update.

### FR-005 note: cut publish-date lookup

"No publish time, so no window is applied" (FR-005, NFR-004) holds for registries that never offer dates. A version whose publish-date lookup was cut (`MissingPublishTime::LookupCut`) is not such a case: it fails closed as `CooldownBlocker::PublishTimeUnknown`. Bulk writes and "Update to <version>" actions do not write it, and the diagnostic says the publish time could not be checked (see [[004-release-freshness-signal/changes/archive/2026-11-29-go-publish-time-enrichment|the 004 delta]]). This holds with the freshness cooldown disabled too: under a native window, a `latest` (or update target) whose lookup was cut is blocked unless the version is locked or exempt, for the "Update N outdated" lens, `deps-cli update`, "Update to <version>" actions and diagnostics; a security fix keeps its target and its title says the publish time could not be checked. Hover stays advisory and says nothing. npm cut causes and cache lifetimes are in [[004-release-freshness-signal/spec|004]] FR-005.

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-001 | Security (untrusted repository) | Native config is repository-controlled input. A hostile config may only lengthen or shorten the delay of a non-security recommendation; it SHALL NOT suppress any diagnostic, alter any edit target to an unlisted version, or cause network access. See #1964 and the `vulnerability` suppression rule of [[094-lsp-per-package-diagnostic-suppression/spec|094]]. |
| NFR-002 | Security (bounded reads) | Every native config read SHALL go through `deps-core::fs_probe::read_to_string_capped` and the existing ancestor search bound `MAX_CONFIG_ANCESTOR_DEPTH`; unbounded or TOCTOU-prone reads are not permitted. Ancestor files SHALL be cached through `mtime_cache`. |
| NFR-003 | Security (resource) | A window value SHALL be clamped to a documented maximum so an absurd value (for example a 10^12 day count) cannot overflow duration arithmetic; overflow SHALL fall back per FR-014. |
| NFR-004 | Network | Candidate collection SHALL add no deps.dev request (settling a document, [[072-deps-dev-gossip-signals/spec]] FR-006, does send them when GOSSIP is enabled), and the feature adds one additional OSV round only when an eligible version would be named or written (FR-022). GOSSIP is not consulted when candidates are collected at fetch time. For Cargo and PyPI it consumes publish times already returned with the version list. For npm, pnpm and Bun, WHEN a native window applies THE SYSTEM SHALL fetch the full package document (the one the freshness signal already fetches; same cache, timeout and size limits), including for `.npmrc`-declared registries through the workspace-gated transport, even with freshness disabled (user-approved exception, #2041). With no native config the request count is unchanged. Where a registry response lacks a publish time, the window does not apply (FR-005); a cut lookup fails closed instead (FR-005 note). |
| NFR-005 | Performance | Hover and completion SHALL remain non-blocking; native windows are resolved at document load or reparse and cached, not on the request path. |
| NFR-006 | Type safety | The native window, its source and the opt-out SHALL be dedicated types (a duration newtype, an enum of sources that is exhaustive and without a catch-all `_` arm), not raw `u64` seconds or `String` labels. |
| NFR-007 | Consistency | The same scenario SHALL give the same hover, diagnostic and action behavior across Cargo, npm/pnpm and uv, differing only in the source label. |
| NFR-008 | Compatibility | With no native config, the native-window feature itself SHALL leave output unchanged. Freshness holds change outdated diagnostics (FR-021), inlay hints (FR-024), lens edits and counts, and refactor and fix actions (FR-018 to FR-020), with or without native config. |
| NFR-009 | Documentation | The mdBook ecosystem pages for the covered ecosystems and the configuration reference SHALL document the behavior and the opt-out. |

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| NativeCooldown | A window read from the project's package-manager config | tool, setting name, window duration, enforcement mode (deny/allow or strict/non-strict), config file path |
| NativeCooldownSource | Exhaustive label of where the window came from | Cargo registry-wide, Cargo per-registry, npm, pnpm, Yarn, Bun, uv (variant set follows the phased rollout) |
| PackageExemption | Per-package opt-out of a native window | package name or glob, exemption kind |
| EffectiveWindow | The window applied to one dependency | duration, optional NativeCooldownSource (absent means only `freshness.cooldown_secs`) |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Cargo `incompatible-publish-age = "allow"` | Window is not applied (FR-004); cooldown is `freshness.cooldown_secs` only |
| Cargo window set but the installed Cargo predates 1.100 | Cargo ignores the key; deps-lsp cannot know the installed version `[NEEDS CLARIFICATION]` item 5 |
| Per-registry `min-publish-age` overrides `global-min-publish-age` | The per-registry value applies to dependencies of that registry (FR-004) |
| Dependency version already in `Cargo.lock` | Stays eligible (FR-006) |
| Newest version is inside the window and a lower eligible version exists | Propose the newest eligible version, never lower than the in-use version |
| No eligible version exists | Show no update, hover states all newer versions are inside the native window; no edit offered |
| npm `before` and `min-release-age` both set | `before` wins (FR-007) |
| `.npmrc` found in an ancestor above the workspace root | Followed only within `MAX_CONFIG_ANCESTOR_DEPTH` |
| pnpm config lives in `.npmrc` instead of `pnpm-workspace.yaml` | Ignored for pnpm settings (pnpm does not read it there) |
| uv `exclude-newer` is an absolute RFC 3339 timestamp | Versions uploaded after the timestamp are ineligible; semantics fixed by `[NEEDS CLARIFICATION]` item 6 |
| uv `exclude-newer-package.<name> = false` | Exempt (FR-017) |
| Malformed or unsupported value (for example `"7 fortnights"`) | Ignored with one warning (FR-014) |
| Native window shorter than `freshness.cooldown_secs` | Resolved by the rule in `[NEEDS CLARIFICATION]` item 3 |
| Advisory fix lies inside the window | Diagnostic stays; fix annotated (FR-011, FR-012) |
| Config file unreadable, oversized, or a symlink loop | Treated as absent, debug-level log, no user-visible error |
| Monorepo with different windows per workspace member | Resolved per manifest scope; nearest config wins following each tool's own precedence |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | The 2026-11-09 repro (`rmcp = "=3.8.0"`, `global-min-publish-age = "7 days"`) no longer yields a plain `Update to 3.9.0` for a non-security case, and names the native source | 100% |
| SC-002 | Per-ecosystem live checks (Cargo, npm, pnpm, uv) where the proposed version matches what the real tool resolves | 100% of verified fixtures |
| SC-003 | Projects with no native config and no held version produce unchanged output | 0 snapshot diffs for those cases |
| SC-004 | Vulnerability diagnostics emitted with a hostile native window set | identical to the no-config run |
| SC-005 | Added network requests per document load | 0 with no native config; with an npm-family window, one full-document request per package, bounded by the freshness cache |
| SC-006 | Duplicate window-parsing or duration-normalization code across ecosystem crates | 0 (single `deps-core` implementation) |

## 8. Agent Boundaries

### Always (without asking)
- Verify each behavior live with the LSP harness against real manifests before concluding (continuous-improvement live-testing principle).
- Route all file reads through `fs_probe` and cache through `mtime_cache`.
- Put shared parsing and duration normalization in `deps-core`.
- Run the full CI-matching check suite before commit.

### Ask First
- Adding a new dependency (for example a duration-string parser); prefer the existing workspace crates.
- Adding a new public configuration key or changing the `deny_unknown_fields` config schema.
- Changing which release-age semantics apply to security-fix updates.
- Extending coverage to an ecosystem not listed in the rollout.

### Never
- Let a native window suppress, downgrade or hide a vulnerability diagnostic.
- Execute or shell out to a package manager to read its effective config.
- Make a network request to resolve a native window.
- Write or modify the user's native package-manager config.
- Edit files under `crates/deps-zed`.
- Add `#[non_exhaustive]` or a catch-all arm to the source enum.

## 9. Open Questions

> [!question] Unresolved items
> 1. Resolved in Phase 2 (pnpm unit is minutes, no assumed default). [was: pnpm `minimumReleaseAge` unit (minutes believed) and pnpm 11 default (1440 believed); confirm from https://pnpm.io/settings/dependency-resolution. If the default is non-zero without any config, does deps-lsp apply it when no pnpm config exists, or only an explicitly declared value?]
> 2. Resolved in Phase 2 (Bun, seconds) and Phase 4 (Yarn, `ms` duration text). [was: Yarn `npmMinimalAgeGate` (>= 4.10) and Bun `[install] minimumReleaseAge` (>= 1.3, seconds believed): confirm units, minimum versions, exemption keys and config locations from primary docs, and decide whether either joins the rollout phase with npm/pnpm.]
> 3. Resolved in Phase 1 (the native window decides eligibility and the explanation). [was: effective-window rule. The finding says "the larger/authoritative of {native window, freshness.cooldown_secs}". When the native window is shorter than `freshness.cooldown_secs`, is the native window authoritative for eligibility (the tool would accept the version) while `freshness.cooldown_secs` still drives the existing "recently published" advisory, or does the larger value win for both? Recommendation: native window decides eligibility and the explanation; `freshness.cooldown_secs` keeps its advisory role unchanged.]
> 4. Resolved in Phase 1 (a fix inside the window is listed unchanged and annotated). [was: security-fix semantics per tool. Cargo `deny` does not exempt security fixes; npm `audit fix` keeps the vulnerable version when blocked. Should a fix inside the native window be offered as an annotated, ordinary edit (the user's tool will then refuse it) or as an annotated non-applicable hint pointing at the tool's override (for Cargo, the env override)? FR-011 holds either way.]
> 5. Resolved in Phase 1 (the window applies whenever configured). [was: Cargo version detection. Cargo ignores the keys before 1.100 (stable 2026-11-12), and the Cargo version may not be knowable (toolchain files, CI). Apply the window whenever configured (recommended: the config express intent), or gate on a detected `rust-version`/toolchain?]
> 6. Resolved in Phase 3 (an absolute cutoff holds every later upload indefinitely). [was: uv `exclude-newer` as an absolute timestamp is a fixed cutoff, not a rolling window. Treat any version uploaded after the cutoff as ineligible (matches uv), and is the duration form evaluated against "now" at each request or at document load? Also confirm how uv's per-file upload time maps onto the per-version publish time deps-pypi already fetches.]
> 7. Resolved in Phase 1 (boolean `freshness.honor_native_cooldown`, repository-level files only). [was: configuration surface and environment. Name and shape of the opt-out (a boolean `freshness.honor_native_cooldown`, a per-ecosystem enum, or both); and whether deps-lsp reads the Cargo `CARGO_*` and npm env overrides from the language-server process environment (editor-launched servers often do not share the terminal environment, and the threat model treats repository files and process env differently). Also whether user-level configs (`~/.cargo/config.toml`, `~/.npmrc`, user `uv.toml`) are honored alongside repository-level ones.]
> 8. [NEEDS CLARIFICATION: Dart and Swift are verified to have no native gate ([[102-installer-level-cooldown-dart-swift/spec|spec 102]], 2026-11-17); confirm from primary docs that Maven, Gradle, NuGet, Composer, Bundler and Go have no native release-age gate as of 2026-11, so the out-of-scope list is correct.]

## 10. Phased Rollout (suggestion)

| Phase | Scope | Rationale |
|-------|-------|-----------|
| 1 | `deps-core` typed native-window value, source enum, and shared duration parser; Cargo reader (`.cargo/config.toml` hierarchy, `deny` semantics, lockfile-eligible rule); LSP and `deps-cli update` wiring; opt-out; mdBook + tests + live test | Rust 1.100 lands 2026-11-12 with deny-by-default semantics when configured, and `deps-cargo` already parses `.cargo/config.toml` (#431) |
| 2 | npm (`.npmrc` via the existing ancestor reader) and pnpm (`pnpm-workspace.yaml` via the existing workspace readers), exclusions; Yarn/Bun if item 2 is resolved | Reuses `mtime_cache`/`fs_probe`; per-package exclusion lists exist |
| 3 | uv (`pyproject.toml` `[tool.uv]`, `uv.toml`), `exclude-newer-package`, absolute-timestamp semantics | Most semantic ambiguity (item 6), so last |

Each phase ships behind the same opt-out and updates `.local/testing/coverage.md` and the relevant playbook per the branching rules.

### Phase 1 resolution (Cargo, #1982)

Resolved open questions and the shape that shipped:

- **Item 3 (effective window):** the native window decides eligibility and the explanation; `freshness.cooldown_secs` also decides the outdated diagnostic, inlay hints and what the lens and code actions may write (FR-018 to FR-024); hover stays advisory. The native hold is independent of `freshness.enabled`.
- **Item 4 (security fixes):** a fix inside the window is listed with its target unchanged, and annotated `inside <source>` (quick fix title, `deps-cli update --security-only` reason). The window never moves a fix target.
- **Item 5 (Cargo version):** the window applies whenever configured; the installed Cargo version is not detected.
- **Item 7 (surface and environment):** boolean opt-out `freshness.honor_native_cooldown` (default `true`). Only repository-level `.cargo/config.toml` files from the manifest directory up to the workspace root are read (the manifest directory alone without a workspace root); `~/.cargo/config.toml`, `$CARGO_HOME/config.toml` and `CARGO_*` environment variables are never read.
- **FR-002 / US-001:** the Phase 1 explain-only narrowing is superseded by FR-018 to FR-024 (#2190, #2191); a version in `Cargo.lock` stays eligible.
- **Read-time gate:** per-version publish times (`PackageVersions::publish_times`) are stored window-independently; the gate runs at read time against the lock maps and one instant (`VersionData::now`), so a `Cargo.lock` change or a release published after the fetch is judged correctly without a refetch.

### Phase 2 resolution (npm, pnpm, Bun, #2041)

- **Reading:** only the project root's own file is read, chosen by the lock file (`package-lock.json`/`npm-shrinkwrap.json` npm, `pnpm-lock.yaml` pnpm, `bun.lock`/`bun.lockb` Bun, `yarn.lock` none); without a lock file `pnpm-workspace.yaml` then `bunfig.toml` select the manager, else npm. The root is the lock file's directory, else the manifest's directory; `~`, member-level files and environment variables are not read.
- **Settings and units:** npm `min-release-age` (whole days) and `before` (RFC 3339 or date-only, midnight UTC; wins in the same file; a malformed `before` falls back to `min-release-age`); pnpm `minimumReleaseAge` (minutes, no assumed default, off with `minimumReleaseAgeStrict: false`); Bun `[install] minimumReleaseAge` (seconds). Fractional, negative, zero and non-numeric values are ignored with a warning.
- **Exemptions:** names, `name@version` (pnpm and Bun also `||`-separated versions) and `*`; npm's `*` never crosses `/`. An unsupported entry or a list above 1024 entries or 512 bytes per entry rejects the whole list.
- **Open pnpm workspace file:** its catalog entries are gated from the buffer, never from disk; `catalog:` dependencies are gated by real name; `overrides` entries are not gated.
- **Cutoff semantics:** a `before` cutoff holds every release published after it, indefinitely (`NativeHold::Indefinite`).
- **Refetch:** publish times are fetched on native demand (`PublishTimeDemand::NativeWindow`); a document whose demand rises (window added through a watched file, an edited buffer, or the opt-out turned off) is refetched in full.
- **Yarn:** implemented in Phase 4 (#2051); see below.

### Phase 3 resolution (uv, #2042)

- **Settings:** `exclude-newer` is a span (`<n> <unit>` with seconds/minutes/hours/days/weeks, or ISO `PnW`/`PnD`/`PTnH`/`PTnM`/`PTnS`) or an RFC 3339 cutoff; calendar units, date-only values and multi-term spans are malformed and ignored with one warning per file. `exclude-newer-package` (PEP 503 normalized names; `false` or `0` turns the window off for that package) wins over the global value.
- **Item 6 (absolute timestamp):** a cutoff holds every release uploaded after it indefinitely (`NativeHold::Indefinite`), unlike a rolling span.
- **Precedence:** only the nearest directory holding `uv.toml` or a `pyproject.toml` with `[tool.uv]` is read; `uv.toml` wins over `[tool.uv]` there; nothing is merged with a farther directory; within that file `exclude-newer-package` beats `exclude-newer`; an invalid value counts as absent.
- **Workspaces:** the nearest ancestor with `[tool.uv.workspace]` whose `members` globs match the project and whose `exclude` globs do not is the root, and a member reads only the root (its own `[tool.uv]` is ignored); otherwise the project's own nearest file applies. Home and `UV_*` variables are never read.
- **Scope:** `pyproject.toml` documents only; `requirements.txt`, Pipfile, direct URL, git and path dependencies get no window. Index-level `exclude-newer` is read in Phase 4 (#2052).
- **Accuracy:** a hold is judged per version by its newest upload time, so deps-lsp may report a hold uv would not apply to an individual file (M3).
- **Wording:** `uv exclude-newer = <span|cutoff>` and `uv exclude-newer-package.<name> = <span|cutoff>`.

### Phase 4 resolution (Yarn #2051, uv index #2052, advisory tests #2053)

- **Yarn file and units:** `<root>/.yarnrc.yml`, chosen by `yarn.lock`. `npmMinimalAgeGate` is `ms`-package duration text: a bare number is minutes; an integer with `s|m|h|d|w` keeps its unit; a fraction or `ms` is converted to seconds (rounded up) and shown in the largest unit dividing it evenly; zero is off; signs, `${...}`, other units and non-scalars are malformed and ignored with a warning. Wording: `yarn npmMinimalAgeGate = <span>`, `yarn npmScopes.<scope>.npmMinimalAgeGate = <span>`, with `(Yarn default)` for the implicit scope window.
- **Version bands:** the gate needs Yarn >= 4.10; per-scope keys exist only in Yarn >= 4.17 (older Yarn rejects the key). The key name under any mapping `npmScopes.<s>` entry, whatever its value, proves >= 4.17 (`ScopedGates::Declared`). Then a scope entry without the key gets Yarn's 1 day default (`GateOrigin::ManagerDefault`), never the global value; an entry with a malformed value drops that value with a warning and falls through to the global window. Without the proof a scope entry carries no window and falls through to the global value; Yarn's global default is never assumed (NFR-008: a file with no gate key anywhere behaves as no `.yarnrc.yml`).
- **Lookup:** unscoped names read the global key only; `@s/x` reads `npmScopes.s`. A non-mapping scope entry is ignored with a warning.
- **Exemptions:** `npmPreapprovedPackages` through the npm exemption syntax; an entry with a version range rejects the whole list with a warning.
- **uv index:** `exclude-newer` (string or `false`) of `[[tool.uv.index]]` / `[[index]]`; precedence package > index > global. A dependency's index is the one `[tool.uv.sources]` pins it to, else the file's only non-explicit index when it is `default = true`; otherwise the global window. Only malformed values of `name`, `default`, `explicit` and `exclude-newer` are reported; other index keys are ignored silently. At most 256 index entries per file are read.
- **F-I1 limitation:** index-level `exclude-newer-package` is not read.
- **Test seam (#2053):** `EcosystemRuntime::with_{npm,pypi}_public_base_for_test` (feature `test-util`) registers the npm/PyPI registry with a mock public base, so CLI tests reach OSV; the base is passed without a trailing slash.

**F1 (Phase 2 follow-up):** steering a recommended fix past a held version (`steer_past_deprecated`) is not implemented, because Cargo never reports `AdvisoryDeprecated`. When another ecosystem needs it, the native steer filter must be applied identically in deps-engine `resolve_fix_target` and every `FixTargetContext` site, or the fix-target verifier and the action desync and a hostile window could hide a fix.

### Eligible version under a held latest (#2190, #2191)

- Fetch time stores a bounded, newest-first candidate list (at most 128 entries, collected within a bounded number of selection turns); `e` is picked at read time. A native window collects candidates even with freshness disabled.
- An ecosystem-unsafe pick ends the list with no retry past it ([[075-cli-update-cooldown-fallback/spec|075]] FR-001); `deps-cli check` now runs the fallback OSV round.
- The Phase 1 "within native cooldown" unplannable outcome is replaced by the held planner outcome (FR-018).
- Change record: [[099-honor-native-package-manager-cooldown/changes/archive/2026-11-25-eligible-version-under-hold|delta, 2026-11-25]].
- The bulk lens writes the newest eligible version like `deps-cli update` (#2192, FR-002, FR-016). Change record: [[099-honor-native-package-manager-cooldown/changes/archive/2026-11-29-lens-plans-eligible-version|delta, 2026-11-29]] (PR #2224).

## 11. See Also

- [[constitution]] — project principles
- [[MOC-specs]] — all specifications
- [[004-release-freshness-signal/spec|004]], [[020-freshness-cooldown-diagnostics-blind/spec|020]] — freshness cooldown signal and diagnostics
- [[075-cli-update-cooldown-fallback/spec|075]], [[076-cli-update-cooldown-fallback-no-lockfile/spec|076]] — deps-cli update cooldown fallback and why a manifest-level exact pin was rejected
- [[072-deps-dev-gossip-signals/spec|072]] — deps.dev GOSSIP cooldown signal
- [[094-lsp-per-package-diagnostic-suppression/spec|094]] — `vulnerability` suppression rule and untrusted-repository threat model
- [[102-installer-level-cooldown-dart-swift/spec|102]] — Dart and Swift have no native gate (verified 2026-11-17)
- Issue #1569 (installer-level cooldown), #1964 (untrusted config must not hide advisories), #431 (Cargo registry config)
- Cargo config reference: https://doc.rust-lang.org/beta/cargo/reference/config.html
- Cargo cooldowns write-up (2026-10-20): https://socket.dev/blog/rust-cargo-cooldowns
- Cargo stabilization PR: https://github.com/rust-lang/cargo/pull/17335 (RFC 3923)
- npm config (`min-release-age`): https://docs.npmjs.com/cli/v11/using-npm/config
- pnpm settings (`minimumReleaseAge`): https://pnpm.io/settings/dependency-resolution
- uv settings (`exclude-newer`): https://docs.astral.sh/uv/reference/settings/#exclude-newer
