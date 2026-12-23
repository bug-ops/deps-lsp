---
tags:
  - sdd
  - delta
  - pypi
created: 2026-12-23
status: merged
related:
  - "[[033-pypi-private-index-support/spec|spec]]"
---

# Delta: operator index (#2631)

Changes to [[033-pypi-private-index-support/spec|spec 033]].

## ADDED

- FR-015 to FR-024 and the accepted limits: section "Amendment r5: operator index (#2631)".

## MODIFIED

### Edge case: operator index setting

Old:

| `pip.conf`/`PIP_INDEX_URL` present, no in-file `--index-url` | No effect in phase 1 (Out of Scope) — dependencies resolve exactly as they do today, against `pypi.org`, which is a known false-negative for that class of project |

New:

| `pip.conf`/`PIP_INDEX_URL` present, no in-file `--index-url` | A sole usable index is queried by `deps-lsp` and `deps-cli` (amendment r5, FR-015 to FR-024); any other routing setting leaves the dependencies unresolved ([[109-mcp-server/spec#FR-020\|109 FR-020]]) |

## Deviations

- FR-020 covers more declaration forms than first planned (`[tool.uv.pip]`, any `[tool.uv.sources]` entry, unknown requirements options), from the security review.
- FR-023 gates lock regeneration per moved dependency, not per ecosystem.
