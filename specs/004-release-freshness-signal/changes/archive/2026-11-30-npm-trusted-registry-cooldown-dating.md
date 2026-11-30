---
aliases:
  - npm cooldown dating for trusted registries
tags:
  - sdd
  - delta
  - ecosystem/npm
created: 2026-11-30
status: archived
related:
  - "[[004-release-freshness-signal/spec|004 Release freshness signal]]"
---

# Delta: npm cooldown dating for trusted registries

> [!info] Scope
> The code now follows NFR-001: only workspace-declared registries are excluded from the freshness-driven publish-time lookup, so trusted declared registries are dated too. The spec text is unchanged.

## ADDED

None.

## MODIFIED

None.

## REMOVED

None.

## Deviations

- User-approved: a private `CooldownDating` enum in `deps-npm` states per registry tier which publish-time demands download the full packument, in place of a boolean gate.
