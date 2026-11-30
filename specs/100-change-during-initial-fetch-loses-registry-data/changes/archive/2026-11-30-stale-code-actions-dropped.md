---
aliases:
  - No code actions for a superseded document
tags:
  - sdd
  - delta
  - lsp
created: 2026-11-30
status: archived
related:
  - "[[100-change-during-initial-fetch-loses-registry-data/spec|100 Change during initial fetch]]"
---

# Delta: No code actions for a superseded document

> [!info] Scope
> Issue #2229. Merged into [[100-change-during-initial-fetch-loses-registry-data/spec|100 Change during initial fetch]] at spec sync (2026-11-30); PR #2248.

## ADDED

### Code actions of a superseded document

WHEN the document was changed, closed or reopened while code actions were being generated THE SYSTEM SHALL return no code actions. Known gap (#2239): a snapshot without a client version does not see a `didOpen` that is still being parsed.

## MODIFIED

None.

## REMOVED

None.
