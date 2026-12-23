---
tags:
  - sdd
  - delta
  - mcp
created: 2026-12-23
status: merged
related:
  - "[[110-mcp-library-docs/spec|spec]]"
---

# Delta: operator index and MSBuild listing memo (#2631, #2635)

Changes to [[110-mcp-library-docs/spec|spec 110]].

## ADDED

### NFR-SEC-007, computed MSBuild imports

  - The listing memo and its 64-directory cap count directories after lexical normalization, so different spellings of one directory count once (#2635). Where normalization changes the path, the written and the normalized directory must resolve to the same target: different targets, only one of them resolving, or a relative path are private.

## MODIFIED

### FR-011

Old:

- `deps-lsp`, `deps-cli` and `check_manifest` report packages that an operator setting redirects as unchecked, which `--fail-on unchecked` counts, with a notice naming the setting ([[109-mcp-server/spec#FR-020|109 FR-020]], #2614; approved by the user).

New:

- `deps-lsp`, `deps-cli` and `check_manifest` report packages that an operator setting redirects as unchecked, which `--fail-on unchecked` counts, with a notice naming the setting ([[109-mcp-server/spec#FR-020|109 FR-020]], #2614; approved by the user). Exception: `deps-lsp` and `deps-cli` look up PyPI packages at a sole operator index instead ([[109-mcp-server/spec#FR-020|109 FR-020]], #2631).

### Known limitations

Old:

| #2631 | `deps-lsp` and `deps-cli` do not query the index the operator configured |
| #2635 | Follow-up to the MSBuild per-call directory listing memo |

New:

| #2640 | Operator-configured indexes are not queried for ecosystems other than PyPI ([[109-mcp-server/spec#FR-020|109 FR-020]], #2631) |
| #2641 | Other PyPI operator settings than a sole replacement index stay unresolved |

## REMOVED

- The #2635 known limitation (resolved).
