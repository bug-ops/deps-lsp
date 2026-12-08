---
tags:
  - sdd
  - delta
created: 2026-12-08
status: merged
issue:
  - 2409
  - 2410
  - 2411
---

# Delta: called-path check, tag-required workflows, honest quick-fix wording

## ADDED

- FR-007: no SHA pin for workflows that require a release tag ref (#2411).
- FR-008: no rewrite when the called path is missing at the latest release (#2410).
- Acceptance scenarios in US-001 and US-002; matching edge cases.

## MODIFIED

### FR-004

- Old: manual edit only when the ref is not a SHA-pinnable tag; tag shape judged syntactically.
- New: manual edit also when the tag index does not hold the ref (#2409).

### FR-006

- Old: resolved exactly as a step action.
- New: the same, except as FR-007 and FR-008 state.

### NFR-PERF-001

- Old: no request type beyond those of step actions.
- New: one budgeted contents request per repository, path and target tag.

### Out of Scope

- Old: checking that the called file exists at the target tag.
- New: checking it only at targets other than the latest release.

## Deviations

- Inconclusive probes do not block an update.
- Only the latest release is probed.
