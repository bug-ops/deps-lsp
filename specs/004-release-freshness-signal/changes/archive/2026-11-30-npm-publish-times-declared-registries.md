---
aliases:
  - npm publish times for declared registries
tags:
  - sdd
  - delta
  - ecosystem/npm
created: 2026-11-30
status: archived
related:
  - "[[004-release-freshness-signal/spec|004 Release freshness signal]]"
---

# Delta: npm publish times for declared registries

> [!info] Scope
> Issue #2240. Merged into [[004-release-freshness-signal/spec|004 Release freshness signal]] at spec sync (2026-11-30).

## ADDED

None.

## MODIFIED

### FR-005 (npm sentences)

- **Old:** the response size limit (96 MiB, origin-pinned, for the public registry; 32 MiB for trusted and workspace-declared registries)
- **New:** the response size limit (96 MiB on every registry tier; redirect rules stay per tier: the public registry is origin-pinned, a trusted registry may redirect off its origin, and every redirect hop of a workspace-declared registry is checked against the registry access policy)
- **Old:** User decision (#2212), with the limit raised by #2227: a package whose full document exceeds the limit of its registry is not updated while a window is active; size-independent publish times are follow-up work (declared registries: #2240)
- **New:** User decision (#2212), with the limit raised by #2227 and extended to declared registries by #2240: a package whose full document exceeds the limit is not updated while a window is active; size-independent publish times are follow-up work

## REMOVED

None.

## Deviations

None.
