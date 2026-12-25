---
aliases:
  - MCP library docs tasks
tags:
  - sdd
  - tasks
  - mcp
created: 2026-12-17
status: shipped
related:
  - "[[110-mcp-library-docs/spec|spec]]"
  - "[[110-mcp-library-docs/plan|plan]]"
---

# Implementation Tasks: library documentation in `deps-mcp` (Phase 1)

> [!info] References
> **Spec**: [[110-mcp-library-docs/spec|spec]] · **Plan**: [[110-mcp-library-docs/plan|plan]]

## Progress

- [x] T001: core documentation model, sanitizer, sectioning and dated cache reads (FR-004, FR-008, NFR-SEC-002, NFR-SEC-003)
- [x] T002: per-ecosystem sources in `deps-engine`, POM and nuspec parsers (FR-007, FR-010, NFR-PERF-001, NFR-SEC-005) — after T001
- [x] T003: private routing: Go hook (#2599) and project-configuration detection (NFR-SEC-007, NFR-SEC-008)
- [x] T004: `library_docs` tool, version selection and failure kinds (FR-001 to FR-006, FR-009) — after T002, T003
- [x] T005: acceptance and adversarial tests (SC-002, SC-004, SC-005) — after T004
- [x] T006: live verification of `release` README for a locked version in Cargo, PyPI, Go and NuGet (SC-001) — after T004

### Delta 2026-12-22 ([[110-mcp-library-docs/changes/archive/2026-12-22-routing-and-sanitizer|delta]])

- [x] T007: routing oracle over project and operator configuration; `private_source` from `resolve_latest` (FR-011, NFR-SEC-007, NFR-SEC-008; #2600, #2602)
- [x] T008: NuGet `unlisted` and deprecation, 403 handling, shared Packagist expansion (FR-001, FR-007, FR-010; #2603, #2604, #2608)
- [x] T009: sanitizer hardening and no `rmcp` payload log (NFR-SEC-001, NFR-SEC-002, NFR-SEC-006; #2605 narrowed, #2607)

### Delta 2026-12-23 ([[110-mcp-library-docs/changes/archive/2026-12-23-routing-batch|delta]])

- [x] T010: sanitizer follows HTML tokenizer and nesting rules (NFR-SEC-002; #2616)
- [x] T011: newest listed NuGet release within 6 requests (FR-007, NFR-PERF-001; #2622)
- [x] T012: routing gaps in project files, Gradle subprojects and MSBuild (NFR-SEC-007; #2615, #2623, #2624, #2626, #2627)

### Issue #2648

- [x] T013: the #2648 tests (`acceptance_library_docs_blocks*.rs`, unit tests in `sanitize.rs`) pass as regression coverage of the sanitizer from PR #2679 (NFR-SEC-002)

Documentation (book, README, CHANGELOG) belongs to the tech-writer and the lead.

## See Also

- [[110-mcp-library-docs/spec|spec]]
- [[MOC-specs]]

## Delta 2026-12-25

See [[110-mcp-library-docs/changes/archive/2026-12-25-index-notices|delta 2026-12-25]].

- [x] Routing exception text and limitations aligned with 109 FR-021 (#2575)
