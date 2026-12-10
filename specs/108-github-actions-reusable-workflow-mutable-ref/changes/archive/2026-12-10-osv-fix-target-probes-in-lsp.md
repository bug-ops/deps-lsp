---
tags:
  - sdd
  - delta
created: 2026-12-10
status: implemented
issue:
  - 2428
---

# Delta: OSV security-fix target called-path probes in LSP

## ADDED

- FR-010: after OSV phase-B resolution commits advisory fix targets in `deps-lsp`, collect and probe their
  called paths via `collect_osv_fix_probe_targets` and `run_target_probes`, prioritized ahead of
  `ProbePhase::PostFetch` probes inside `run_pass` under shared probe budgets.

## MODIFIED

### FR-008

- Old: applies to latest release or older targets checked under FR-009.
- New: applies to latest release or older targets checked under FR-009 or FR-010.

### NFR-PERF-001

- Old: contents requests come from FR-008 and FR-009.
- New: contents requests come from FR-008, FR-009, and FR-010, with FR-010 fix targets scheduled before
  `ProbePhase::PostFetch` inside `run_pass`.

### Out of Scope / Edge Cases

- Old: all older targets stay unchecked in the editor when the latest release still contains the called path.
- New: OSV security-fix targets offered as quick fixes are probed in `deps-lsp` (FR-010); other older
  targets outside the FR-009 window remain unchecked in the editor while the latest release has the path.
