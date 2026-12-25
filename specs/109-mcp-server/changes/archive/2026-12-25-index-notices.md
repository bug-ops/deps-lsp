---
tags:
  - sdd
  - delta
  - mcp
created: 2026-12-25
status: merged
related:
  - "[[109-mcp-server/spec|spec]]"
---

# Delta: index notices

Changes to [[109-mcp-server/spec|spec 109]] from branch `index-notices` (PR #2723).

## ADDED

- FR-021: `resolve_latest` asks the operator's own registry for a name kept off public registries (#2575).
- FR-019: `index_source_unread` and `index_sources_omitted` notices (#2662).

## MODIFIED

| Requirement | Old | New |
|---|---|---|
| Out of Scope | `resolve_latest` against private or alternate registries | only those outside FR-021 |
| FR-010 | a name not found public fails with `private_source` | it goes to no public host; FR-021 applies, else `private_source` |
| FR-020 | `check_manifest` shows no note about an unread index declaration | it reports `index_source_unread`; it still sends nothing to an operator index |
| Data Model | coverage notice: kind, setting | kind, setting, source or count |
| Known limitations | #2575 | #2692 |

## Deviations

| Deviation | Approved by |
|---|---|
| A crate declared directly and also inherited under an alias from another registry is answered from the direct declaration: the name goes only to a registry the member manifest itself names | review (accepted) |
| A crate inherited through a renamed workspace root entry is refused | review (accepted) |
| A Bundler mirror's 404 is `registry_unavailable`, not `package_not_found`, because a mirror without the compact index answers 404 for gems it serves | review (accepted) |
| A shortened path outside the root shows only `<outside workspace>`; unsaved text lists no source outside the root | review (accepted) |
