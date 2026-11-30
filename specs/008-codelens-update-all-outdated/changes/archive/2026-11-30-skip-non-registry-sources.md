---
aliases:
  - Update and hints skip non-registry sources
tags:
  - sdd
  - delta
  - cross-ecosystem
created: 2026-11-30
status: archived
related:
  - "[[008-codelens-update-all-outdated/spec|008 Update all outdated]]"
---

# Delta: Update and hints skip non-registry sources

> [!info] Scope
> Issue #2234. Merged into [[008-codelens-update-all-outdated/spec|008 Update all outdated]] at spec sync (2026-11-30); PR #2248.

## ADDED

### Non-registry sources are skipped

`update`, update lenses and inlay hints SHALL NOT act on a dependency whose source the registry cannot resolve (a local path or other non-registry source), even when the same package name is also declared from the registry in the same manifest.

## MODIFIED

None.

## REMOVED

None.
