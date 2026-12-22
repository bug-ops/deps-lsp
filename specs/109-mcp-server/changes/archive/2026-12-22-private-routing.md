---
tags:
  - sdd
  - delta
  - mcp
created: 2026-12-22
status: merged
related:
  - "[[109-mcp-server/spec|spec]]"
---

# Delta: private routing

## ADDED

- Failure kind `private_source` (FR-015).

## MODIFIED

### FR-010 (private routing, #2600)

Old:

> WHEN `resolve_latest` is called THE SYSTEM SHALL resolve the package against the ecosystem's default public route (operator environment such as `GOPROXY` or configured mirrors still applies; a Go module matching `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB`, or with undeterminable routing, is never named to `proxy.golang.org` and fails as `registry_unavailable` when no permitted chain exists, #2599) and

New:

> WHEN `resolve_latest` is called THE SYSTEM SHALL resolve the package against the ecosystem's default public route, and only when the routing check of [[110-mcp-library-docs/spec#NFR-SEC-007|110 NFR-SEC-007]] finds the name public; otherwise it SHALL fail with `private_source` and name it to no public host (also behind a corporate mirror). Go keeps its own rules: operator `GOPROXY` still applies, and a module matching `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB`, or with undeterminable routing, is never named to `proxy.golang.org` and fails as `registry_unavailable` when no permitted chain exists (#2599). It SHALL

### Failure kinds (FR-015)

Old:

> `docs_unavailable`, `timeout`.

New:

> `docs_unavailable`, `private_source`, `timeout`.

### Containment callout (routing reads)

Old:

> These may lie outside the workspace root and may influence registry routing. User decision, 2026-12-16.

New:

> These may lie outside the workspace root and may influence registry routing. User decision, 2026-12-16. The routing check of `resolve_latest` and `library_docs` also reads operator and system configuration there, for its verdict only ([[110-mcp-library-docs/spec#NFR-SEC-008|110 NFR-SEC-008]]).

### Known limitations

Old:

> | #2587 | A failed OSV query can be masked when several versions of a dependency are locked |

New:

> | #2587 | A failed OSV query can be masked when several versions of a dependency are locked |
> | #2614 | `check_manifest` does not apply operator-level registry routing |
> | #2615 | Some project-file registry routing is lost by the parsers |
> | #2617 | Name-only calls do not see routing configuration below the workspace root |
> | #2620 | Clients are not told that Go published spellings were not looked up |

## REMOVED

Nothing.

## Deviations

- `resolve_latest` refuses privately routed names, also for corporate-mirror users; approved by the user.
