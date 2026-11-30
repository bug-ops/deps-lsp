---
aliases:
  - Refs ahead of the latest release are not offered older tags
tags:
  - sdd
  - delta
  - cross-ecosystem
created: 2026-11-30
status: archived
related:
  - "[[087-commit-lineage-membership-probe/spec|087 Commit lineage probe]]"
---

# Delta: Refs ahead of the latest release are not offered older tags

> [!info] Scope
> Issue #2233. Merged into [[087-commit-lineage-membership-probe/spec|087 Commit lineage probe]] at spec sync (2026-11-30); PR #2248.

## ADDED

### Refs ahead of the latest release

For GitHub Actions, GitLab CI and pre-commit, a ref ordered above the latest release (such as `v5.0.0-beta` while the latest is `v4.3.1`) SHALL be offered only newer releases by "Update to", never older tags, unless the pinned version is yanked. A SHA pin is judged by the tags of its commit, not by its comment. A commit proven ahead (FR-004) still hides the whole list.

## MODIFIED

None.

## REMOVED

None.
