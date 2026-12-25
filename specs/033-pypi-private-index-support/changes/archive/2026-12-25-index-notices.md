---
tags:
  - sdd
  - delta
  - pypi
created: 2026-12-25
status: merged
related:
  - "[[033-pypi-private-index-support/spec|spec]]"
---

# Delta: index notices

Changes to [[033-pypi-private-index-support/spec|spec 033]] from branch `index-notices` (PR #2723).

## MODIFIED

| Requirement | Old | New |
|---|---|---|
| FR-022 | `deps-mcp` does not opt in to index queries | exception: `resolve_latest` ([[109-mcp-server/spec#FR-021|109 FR-021]]; #2575) |
| FR-028 | with a setting, the package stays unresolved under the generic notice | a package held back only by unread sources gets one notice per source (#2678); `check_manifest` reports the no-setting case (#2662) |
