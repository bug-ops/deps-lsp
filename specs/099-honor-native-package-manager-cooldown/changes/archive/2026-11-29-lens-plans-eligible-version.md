---
aliases:
  - Lens plans the newest eligible version
tags:
  - sdd
  - delta
  - cross-ecosystem
  - deps-core
  - deps-lsp
  - deps-cli
created: 2026-11-29
status: archived
related:
  - "[[099-honor-native-package-manager-cooldown/spec|099 Honor native package-manager cooldown]]"
---

# Delta: lens plans the newest eligible version

> [!info] Scope
> Issues #2192 (user-approved: the lens exception is removed) and #2199. Merged into [[099-honor-native-package-manager-cooldown/spec|099 Honor native package-manager cooldown]] at spec sync (2026-11-29); PR pending.

## ADDED

### FR-005 note: cut publish-date lookup

"No publish time, so no window is applied" (FR-005, NFR-004) holds for registries that never offer dates. A version whose publish-date lookup was cut (`MissingPublishTime::LookupCut`) is not such a case: it fails closed as `CooldownBlocker::PublishTimeUnknown`. Bulk writes and "Update to <version>" actions do not write it, and the diagnostic says the publish time could not be checked (see [[004-release-freshness-signal/changes/archive/2026-11-29-go-publish-time-enrichment|the 004 delta]]).

## MODIFIED

### FR-002

- **Old:** WHEN a version is held THE SYSTEM SHALL NOT write it, except a security-fix target (FR-019); `check`, LSP diagnostics and inlay hints SHALL be judged against the newest eligible version (FR-021, FR-024) and `deps-cli update` SHALL propose it (FR-023). Hover stays advisory. The bulk lens follows the lens exception below.
- **New:** WHEN a version is held THE SYSTEM SHALL NOT write it, except a security-fix target (FR-019); `check`, LSP diagnostics and inlay hints SHALL be judged against the newest eligible version (FR-021, FR-024) and `deps-cli update` SHALL propose it (FR-023). Hover stays advisory. The bulk lens and its command write the newest eligible version in place of a held `latest`, planned exactly as `deps-cli update` plans it (FR-016).

### FR-016

- **Old:** WHEN `deps-cli update` computes its cooldown fallback THE SYSTEM SHALL apply the same effective window as the LSP for the same manifest, so both interfaces produce identical edits, except that the LSP bulk lens skips held dependencies (lens exception below).
- **New:** WHEN `deps-cli update` computes its cooldown fallback THE SYSTEM SHALL apply the same effective window as the LSP for the same manifest, so both interfaces produce identical edits, the "Update N outdated" lens and its command included.

### FR-018

- **Old:** WHEN a version is held THE SYSTEM SHALL NOT write it through the "Update N outdated" lens or its command, and SHALL NOT offer a refactor action "Update to <that version>"; the lens count SHALL exclude held dependencies. A held dependency SHALL be a typed planner outcome that keeps current and target and is never written; an OSV `Flagged` or `Unverified` outcome takes precedence. For refactor actions an unknown publish time counts as eligible, and publish times stored at fetch time are used when the registry's version list lacks them. The lens command SHALL plan from the same inputs as the lens, so it never writes an OSV-flagged or not-yet-verified `latest`. With no window in effect, planned edits and actions are unchanged apart from that OSV rule.
- **New:** WHEN a version is held THE SYSTEM SHALL NOT write it through the "Update N outdated" lens or its command, and SHALL NOT offer a refactor action "Update to <that version>"; the lens count SHALL include a held dependency only when its newest eligible version is written in its place. A held dependency SHALL be a typed planner outcome that keeps current and target, and its target is never written; an OSV `Flagged` or `Unverified` outcome takes precedence. For refactor actions an unknown publish time counts as eligible, except after a cut publish-date lookup (FR-005 note below), and publish times stored at fetch time are used when the registry's version list lacks them. The lens command SHALL plan from the same inputs as the lens, so it never writes an OSV-flagged or not-yet-verified `latest`. With no window in effect, planned edits and actions are unchanged apart from that OSV rule.

## REMOVED

- The "Lens exception" subsection of section 3 (heading and warning callout).
- The deviation "NuGet re-parses versions on each candidate pick; follow-up #2199 (P4)", recorded in [[099-honor-native-package-manager-cooldown/changes/archive/2026-11-25-eligible-version-under-hold|the 2026-11-25 delta]] (the archived file stays as written).

## Deviations

- A cut publish-date lookup fails closed, which narrows FR-018's "unknown publish time counts as eligible" (user-approved).
- A zero cooldown window holds nothing.
- Follow-ups: #2211, #2214, #2221, #2223.
