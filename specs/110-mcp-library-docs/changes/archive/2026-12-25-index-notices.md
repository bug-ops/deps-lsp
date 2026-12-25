---
tags:
  - sdd
  - delta
  - mcp
created: 2026-12-25
status: merged
related:
  - "[[110-mcp-library-docs/spec|spec]]"
---

# Delta: index notices

Changes to [[110-mcp-library-docs/spec|spec 110]] from branch `index-notices` (PR #2723).

## MODIFIED

| Section | Old | New |
|---|---|---|
| Go and private routing amendments | `resolve_latest` fails as `private_source` for a rerouted name | it asks no public registry and may ask the operator's own ([[109-mcp-server/spec#FR-021|109 FR-021]]) |
| Known limitations, #2640 | operator indexes are not queried by `deps-mcp` | only by `resolve_latest` |

NFR-SEC-007 is unchanged: no public host receives the name, and `library_docs` asks no operator registry.
