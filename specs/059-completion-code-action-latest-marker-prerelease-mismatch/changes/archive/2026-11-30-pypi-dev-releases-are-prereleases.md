---
aliases:
  - PyPI development releases are pre-releases
tags:
  - sdd
  - delta
  - ecosystem/pypi
created: 2026-11-30
status: archived
related:
  - "[[059-completion-code-action-latest-marker-prerelease-mismatch/spec|059 Latest marker and pre-releases]]"
---

# Delta: PyPI development releases are pre-releases

> [!info] Scope
> Issue #2233. Merged into [[059-completion-code-action-latest-marker-prerelease-mismatch/spec|059 Latest marker and pre-releases]] at spec sync (2026-11-30); PR #2248.

## ADDED

### PyPI development releases

A PyPI development release (`.devN`) SHALL count as a pre-release, like `rcN`: it is not chosen as the latest stable version, not marked `(latest)` while a stable release is available, and not offered as an update target on that basis.

## MODIFIED

None.

## REMOVED

None.
