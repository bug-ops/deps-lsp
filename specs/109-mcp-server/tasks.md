---
aliases:
  - MCP server tasks
tags:
  - sdd
  - tasks
  - mcp
created: 2026-12-16
status: shipped
related:
  - "[[109-mcp-server/spec|spec]]"
  - "[[109-mcp-server/plan|plan]]"
---

# Implementation Tasks: MCP server (`deps-mcp`)

> [!info] References
> **Spec**: [[109-mcp-server/spec|spec]] · **Plan**: [[109-mcp-server/plan|plan]] · **Total tasks**: 11, in 6 work packages, one PR

## Progress

- [x] T001 (WP1): advisory lookup by id
- [x] T002 (WP1): trust lookup seam and latest-satisfying pick
- [x] T003 (WP1): registry identity validation
- [x] T004 (WP2): runtime, walk, config and location seams
- [x] T005 (WP2): shared update pipeline
- [x] T006 (WP3): manifest inspection
- [x] T007 (WP4): deps-mcp crate, containment and server
- [x] T008 (WP4): check_manifest and explain_advisory
- [x] T009 (WP5): resolve_latest
- [x] T010 (WP5): suggest_update
- [ ] T011 (WP6): CI, release and supply-chain wiring

## Dependency Graph

```mermaid
graph TD
    T001 --> T008[T008: check + explain]
    T002 --> T006[T006: inspection]
    T004[T004: deps-cli seams] --> T006
    T005[T005: update pipeline] --> T010[T010: suggest_update]
    T004 --> T007[T007: crate + server]
    T006 --> T008
    T007 --> T008
    T003[T003: name validation] --> T009[T009: resolve_latest]
    T008 --> T009
    T009 --> T010
    T008 --> T011[T011: CI + release]
```

WP1 and WP2 can run in parallel.

---

## WP1: deps-core

### T001: Advisory lookup by id

**Spec reference**: [[109-mcp-server/spec#FR-014|FR-014]]
**Acceptance criteria**:
- [x] `OsvClient::advisory_record` meets the [[109-mcp-server/plan#12. Contracts|contract]], reusing the raw record cache, single-flight and semaphore
- [x] In-flight cell holds `RecordFetch`; the scan path maps `NotFound` and `Failed` to today's `None`
- [x] A test pins the 6 h expiry; #1535/#1539 tests pass unchanged
**Dependencies**: none
**Files**: `crates/deps-core/src/osv/{mod.rs,types.rs}`
**Complexity**: medium

### T002: Trust lookup seam and latest-satisfying pick

**Spec reference**: [[109-mcp-server/spec#FR-006|FR-006]], [[109-mcp-server/spec#FR-007|FR-007]]
**Acceptance criteria**:
- [x] `DepsDevClient::trust_target` (replaces `trust_signal_for`) builds targets only through `DepsDevScope::target`
- [x] `lsp_helpers::latest_satisfying` (replaces `latest_satisfying_in`) returns `LatestSatisfying` per contract, without I/O
- [x] Tests cover all three variants, yanked skipping and the offline and non-public `None` paths
**Dependencies**: none
**Files**: `crates/deps-core/src/deps_dev/mod.rs`, `crates/deps-core/src/lsp_helpers/{mod.rs,prerelease.rs}`
**Complexity**: medium

### T003: Registry identity validation

**Spec reference**: [[109-mcp-server/spec#FR-011|FR-011]]
**Acceptance criteria**:
- [x] `validate_registry_package_name` provided method, default equal to `validate_package_name`
- [x] Overrides for github-actions, gitlab-ci, maven, gradle, nuget, swift, each with a unit test (passes the base check, rejected by the override)
**Dependencies**: none
**Files**: `crates/deps-core/src/lsp_helpers/formatter.rs`, `crates/deps-{github-actions,maven,gradle,nuget,swift}/src/formatter.rs`
**Complexity**: low

## WP2: deps-cli seams

### T004: Runtime, walk, config and location seams

**Spec reference**: [[109-mcp-server/spec#FR-002|FR-002]], [[109-mcp-server/spec#FR-003|FR-003]], [[109-mcp-server/spec#FR-018|FR-018]]
**Acceptance criteria**:
- [x] `pub mod runtime` holds `RuntimeHandles`, `build_runtime_handles` (returns `StartupWarning`s), `check_context`, `flush_disk_cache`, the egress-notice guard and `sanitizing_field_format`
- [x] `walk::walk_from`, `config::check_config_lookup`, `ManifestLocation`/`UnsavedManifest`, `analyze_manifest_at`, `update_item_document` added; `analyze_manifest` and `walk` signatures unchanged
- [x] `main.rs` uses them; all snapshots and `deps-cli` stderr byte-identical
**Dependencies**: none
**Files**: `crates/deps-cli/src/{lib.rs,main.rs,runtime.rs,walk.rs,config.rs,analyze.rs,format/json.rs}`
**Complexity**: high

### T005: Shared update pipeline

**Spec reference**: [[109-mcp-server/spec#FR-012|FR-012]], [[109-mcp-server/spec#FR-013|FR-013]]
**Acceptance criteria**:
- [x] `update::run` provides `RunMode` (re-export) and `analysis_scope()`, `PlanRequest` (`new(mode, packages, &IgnoreRules)`, `with_group`, `with_scope`), `check_gates`, `plan_checked`, `CheckedPlan`, `PlanGate`
- [x] `main.rs` goes through it and keeps its own messages; output byte-identical
- [x] Tests cover gate order, replan on `ProbeEffect::Republish` and the offline path
**Dependencies**: T004
**Files**: `crates/deps-cli/src/update/run.rs`, `crates/deps-cli/src/main.rs`
**Complexity**: high

## WP3: inspection

### T006: Manifest inspection

**Spec reference**: [[109-mcp-server/spec#FR-005|FR-005]] to [[109-mcp-server/spec#FR-008|FR-008]]
**Acceptance criteria**:
- [x] `report::inspect_manifest` with `InspectDepth`; `check_manifest` delegates with `Findings`
- [x] Coverage counters filled, including lock walk gaps (sanitized), probe report fields and `truncated_at`
- [x] Trust cap 50, concurrency 4, `trust_cap_reached`
- [x] Mockito hit counts equal under `Findings` and `Full` per covered ecosystem (`depth_parity` test over 15 manifests, #2577)
- [x] `Unsaved` yields no lock data even with a sibling lockfile in cwd
**Dependencies**: T002, T004
**Files**: `crates/deps-cli/src/report.rs`, `crates/deps-cli/src/report/inspect.rs`
**Complexity**: high

## WP4: deps-mcp core

### T007: Crate, containment and server

**Spec reference**: [[109-mcp-server/spec#FR-001|FR-001]] to [[109-mcp-server/spec#FR-004|FR-004]], [[109-mcp-server/spec#FR-015|FR-015]], [[109-mcp-server/spec#FR-016|FR-016]]
**Acceptance criteria**:
- [x] Workspace member and `rmcp` dependency added; print lints denied
- [x] `--workspace-root`, `--config`; `WorkspaceRoot`, `WorkspacePath`, `VirtualPath` per contracts with tests
- [x] Failure mapping, semaphore, deadline, cancellation, shutdown flush
- [x] In-process duplex test lists the tools
- [x] `deps-engine` `lib.rs` adapter doc line updated
**Dependencies**: T004
**Files**: root `Cargo.toml`, `crates/deps-mcp/**`, `crates/deps-engine/src/lib.rs`
**Complexity**: high

### T008: check_manifest and explain_advisory

**Spec reference**: [[109-mcp-server/spec#FR-005|FR-005]] to [[109-mcp-server/spec#FR-009|FR-009]], [[109-mcp-server/spec#FR-014|FR-014]]
**Acceptance criteria**:
- [x] Path and text sources; hint-only rule derived from the trait, tested over `EcosystemId::ALL`
- [x] Tool description lists hint-only ecosystems and the `virtual_path` for the others; the `invalid_input` message names the exact value to retry with
- [x] Text mode parses and produces findings for all 15 ecosystems
- [x] `uri.path()` filesystem uses audited (`rg 'Path::new\(.*uri\.path\(\)'` and similar)
- [x] `explain_advisory` returns the three outcomes
**Dependencies**: T001, T006, T007
**Files**: `crates/deps-mcp/src/tools/{check.rs,advisory.rs}`, `crates/deps-mcp/tests/`
**Complexity**: high

## WP5: version tools

### T009: resolve_latest

**Spec reference**: [[109-mcp-server/spec#FR-010|FR-010]], [[109-mcp-server/spec#FR-011|FR-011]]
**Acceptance criteria**:
- [x] One test per row of the identity table
- [x] Rejected names make no request; failure kinds per contract
**Dependencies**: T003, T008
**Files**: `crates/deps-mcp/src/tools/resolve.rs`
**Complexity**: medium

### T010: suggest_update

**Spec reference**: [[109-mcp-server/spec#FR-012|FR-012]], [[109-mcp-server/spec#FR-013|FR-013]]
**Acceptance criteria**:
- [x] Both modes through `update::run`; result matches `deps-cli update --dry-run` in a parity test
- [x] `range`, `current_text`, `new_text`, `target_probes_unanswered`, `latest_osv_unchecked` present
- [x] File unchanged after the call
**Dependencies**: T005, T009
**Files**: `crates/deps-mcp/src/tools/suggest.rs`
**Complexity**: medium

## WP6: delivery

### T011: CI, release and supply-chain wiring

**Spec reference**: [[109-mcp-server/spec#FR-017|FR-017]], [[109-mcp-server/spec#NFR-SEC-002|NFR-SEC-002]]
**Acceptance criteria**:
- [ ] `release.yml` and `ci.yml` changes per [[109-mcp-server/plan#9. Rollout|plan section 9]]; actions pinned to SHAs; YAML passes `fy validate` (open: `fy` is not installed, YAML was checked with another parser; `release.yml` was not exercised)
- [x] Codecov component added
- [x] `cargo deny check` passes; `cargo tree -i ring` is empty
**Dependencies**: T008
**Files**: `.github/workflows/{ci.yml,release.yml}`, `.github/codecov.yml`
**Complexity**: medium

---

## Delta 2026-12-23

See [[109-mcp-server/changes/archive/2026-12-23-routing-batch|delta]].

- [x] T012: operator routing in parsers, `deps-cli`, `deps-lsp` and `check_manifest` (FR-019, FR-020; #2614)
- [x] T013: `resolve_latest` `path` (FR-010; #2617)
- [x] T014: Go `coverage_notices` and known published spellings (FR-019; #2619, #2620)

## Delta 2026-12-25

See [[109-mcp-server/changes/archive/2026-12-25-index-notices|delta 2026-12-25]].

- [x] T015: `index_source_unread` and `index_sources_omitted` notices (FR-019; #2662)
- [x] T016: `resolve_latest` asks the operator's index or Cargo registry (FR-021; #2575)

---

## Implementation Notes

Not developer tasks: CHANGELOG (team lead), book and README including `crates/deps-mcp/README.md` (tech-writer), live test and testing playbook (live-tester).

### Gotchas

- Every existing `deps-cli` snapshot must stay byte-identical.
- `Option` output fields without `skip_serializing_if` become required in the schema.
- `for_uri` splits the raw `uri.path()` on `/`; never percent-encode a virtual path.

## See Also

- [[109-mcp-server/spec|spec]]
- [[109-mcp-server/plan|plan]]
- [[MOC-specs]]
