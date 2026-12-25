---
tags:
  - sdd
  - delta
  - cargo
created: 2026-12-25
status: merged
related:
  - "[[023-cargo-custom-registries/spec|spec]]"
---

# Delta: index notices

Changes to [[023-cargo-custom-registries/spec|spec 023]] from branch `index-notices` (PR #2723).

## MODIFIED

| Requirement | Old | New |
|---|---|---|
| FR-004 | without `CARGO_HOME`, no path derived from `HOME` is read | exception for `deps-mcp` `resolve_latest`: `~/.cargo/config.toml` outside the workspace (#2575) |

## ADDED

- Note: `deps-mcp` asks an operator-declared registry without its token.

## Deviations

| Deviation | Approved by |
|---|---|
| The FR-004 exception above | user |
