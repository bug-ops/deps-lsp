---
aliases:
  - Reusable Workflow Mutable Ref
tags:
  - sdd
  - spec
  - security
  - github-actions
created: 2026-12-06
status: shipped
related:
  - "[[constitution]]"
  - "[[031-github-actions-sha-pin-diagnostic/spec|GitHub Actions mutable-ref-pin diagnostic]]"
issue:
  - 2382
  - 2400
  - 2409
  - 2410
  - 2411
  - 2422
  - 2428
---

# Feature: Mutable-ref diagnostic for reusable-workflow calls

## 1. Overview

### Problem Statement

A job-level `uses: owner/repo/.github/workflows/x.yml@main` gets no `mutable-ref` finding, although the
called workflow can change under the same ref. [[031-github-actions-sha-pin-diagnostic/spec]] excluded
these calls because they have no version lookup. Mutability does not need one.

### Goal

Every remote reusable-workflow call not pinned to a full commit SHA is reported as `mutable-ref`, in the
LSP server and in `deps-cli check`.

### Out of Scope

- Step-level branch pins (`owner/repo@main`), which still get no finding
  ([[031-github-actions-sha-pin-diagnostic/spec]], branch pins deferred).
- Checking older non-OSV-fix tags in the editor while the latest release contains the called path, and
  tags outside the FR-009 window (for example cooldown fallback targets when latest still has the path).
  OSV security-fix targets offered as quick fixes in `deps-lsp` are checked under FR-010.

Version lookup, SHA pinning and SHA-comment verification, first excluded here, are covered by FR-006
(issue #2400).

## 2. User Stories

### US-001: See mutable reusable-workflow refs

AS A maintainer of CI workflows
I WANT a finding when a job calls a reusable workflow by tag or branch
SO THAT I can pin it to a commit SHA

```
GIVEN a workflow with job-level `uses: org/repo/.github/workflows/ci.yml@main`
WHEN  diagnostics are generated or `deps-cli check` runs
THEN  one `mutable-ref` finding points at `main` and says the fix is a manual edit
```

```
GIVEN a job calling a `slsa-framework/slsa-github-generator` reusable workflow by `@v2.0.0`
WHEN  diagnostics are generated
THEN  the finding says a release tag ref is required and does not advise SHA pinning
```

### US-002: Keep reusable-workflow refs up to date

AS A maintainer of CI workflows
I WANT reusable-workflow calls versioned and pinned like step actions
SO THAT I do not maintain them by hand

```
GIVEN a job calling `org/repo/.github/workflows/ci.yml@v1` and a newer tag `v2` in `org/repo`
WHEN  `deps-cli check` or `deps-cli update` runs
THEN  the call is reported outdated and `update` rewrites its ref
```

```
GIVEN the latest release of `org/repo` no longer contains `.github/workflows/ci.yml`
WHEN  `deps-cli update` runs
THEN  the ref is not rewritten and the call is reported as skipped with that reason
```

## 3. Functional Requirements

### FR-001

WHEN a remote reusable-workflow call has a ref that is not a full commit SHA (tag or branch) THE SYSTEM
SHALL emit one mutable-ref-pin diagnostic anchored on the ref, with the same diagnostic code and
category as for step-level actions.

**Priority**: must

> [!note]
> Branch refs are included here although step-level branch pins are not flagged: the issue's case is
> `@main`, and a non-SHA ref is mutable without any registry confirmation.

### FR-002

WHEN the ref is a full commit SHA, with or without a trailing comment, or the call is local
(`./.github/workflows/x.yml`) THE SYSTEM SHALL NOT emit the diagnostic.

**Priority**: must

### FR-003

THE SYSTEM SHALL apply the existing `mutable_ref_pin_enabled` toggle and `mutable_ref_pin` severity to
this diagnostic.

**Priority**: must

### FR-004

THE SYSTEM SHALL mark the finding as a manual edit when the ref is not a SHA-pinnable tag (for example
a branch, an abbreviated SHA, or a quoted or flow scalar) or when the host repository's tag index does
not hold the ref, and SHALL NOT call a branch ref a tag in its message. FR-007 findings are exempt.

> [!note]
> A quick fix is promised only when the tag index can supply the commit (issue #2409). Without an index
> (offline, or an inaccessible private host) every reusable-workflow finding says "manual edit".

**Priority**: must

### FR-005

Superseded by FR-006 (#2400). The number is not reused.

### FR-006

THE SYSTEM SHALL resolve a remote reusable-workflow call against the tags of its host repository
exactly as a step action: registry and OSV lookups, outdated and unknown-ref findings, hover,
completion, inlay hints, code lens, `update` edits, the "Pin to commit SHA" quick fix, "pin all"
edits and SHA-comment verification, except as FR-007 and FR-008 state. FR-001 and its wording stay
specific to reusable workflows.

**Priority**: must

### FR-007

WHEN a reusable-workflow call targets a repository whose workflows require a release tag ref
(`slsa-framework/slsa-github-generator`, matched case-insensitively) THE SYSTEM SHALL offer no SHA pin
(quick fix, code lens, "pin all", hover footer) and SHALL keep the mutable-ref finding with a message
that a release tag ref (`@vX.Y.Z`) is required, so SHA pinning is not applicable.

**Priority**: must

### FR-008

WHEN the GitHub contents API answers `404` for the path a reusable-workflow call or subdirectory action
names at the tag an update would write (latest release or an older target checked under FR-009 or FR-010) THE
SYSTEM SHALL NOT rewrite or offer to rewrite the tag or SHA pin to it, and `deps-cli update` SHALL report the call as skipped (`NotSafelyEditable`, called path missing at
the target tag) with its current and target versions.

> [!note]
> Only an authoritative `404` withholds the edit. Offline, rate-limited, over-budget or otherwise
> inconclusive probes update as before. A path with characters outside `[A-Za-z0-9._-/]`, a `.` or `..`
> segment, or more than 512 bytes is never sent to the API and is not checked.

**Priority**: must

### FR-009

WHEN the latest release is proven to lack the called path THE SYSTEM SHALL also check, after versions are
fetched, the targets of the newest stable releases above the current ref (as many as version completion
lists; prereleases only when the current ref is one), reading the already fetched release list. WHEN the
latest release is not proven to lack the path THE SYSTEM SHALL NOT check older tags in that pass.

WHEN `deps-cli update` has planned its writes THE SYSTEM SHALL check the exact versions it is about to
write and, if one is proven to lack the path, plan again without writing it.

> [!note]
> Offline, nothing is checked. Over the probe budget the target is written unchecked and `update` warns.

**Priority**: must

### FR-010

WHEN phase-B OSV resolution in `deps-lsp` commits an advisory fix target for a reusable-workflow call or
subdirectory action THE SYSTEM SHALL collect those fix targets and probe their called path via the same
contents check (`collect_osv_fix_probe_targets` / `run_target_probes` in `crates/deps-lsp/src/document/probes.rs`,
triggered after `run_osv_phase_b_and_commit` in `osv_scan.rs`), prioritizing those fix-target probes ahead of
`ProbePhase::PostFetch` probes inside `run_pass` so unauthenticated probe budgets do not starve OSV quick-fix
verification even when the latest release still contains the path.

**Priority**: must

## 4. Non-Functional Requirements

### NFR-PERF-001

Lookups for the same host repository share the tag index. The only request type added for called paths
is the contents request of FR-008, FR-009, and FR-010: at most one per repository, path and target tag in a probe pass, drawn
from the shared probe budget, with the answer reused for 15 minutes. In `deps-lsp`, OSV fix targets from
FR-010 run ahead of general `ProbePhase::PostFetch` probes within the shared probe budget.

### NFR-SEC-001

Ref text and name in the message are sanitized, truncated and redacted as for step-level findings.

## 5. Edge Cases

| Scenario | Expected Behavior |
|----------|-------------------|
| `@v1` or `@v1.2.3` | Finding (FR-001) |
| Quoted scalar | Finding, anchored inside the quotes |
| Abbreviated SHA | Finding (not a full commit SHA) |
| `--offline` | Mutable-ref finding still emitted (it needs no lookup) |
| `uses:` without `@`, or with an empty ref | Existing behaviour, unchanged |
| Escaped value that cannot be located | Reported as unsupported |
| Latest tag no longer contains the called file | Ref not rewritten; `update` reports a skip (FR-008) |
| Path probe offline, rate-limited or over budget | Ref rewritten as before (FR-008) |
| Older target, latest lacks the path | Checked within the FR-009 window |
| Older OSV fix target, latest has the path | Checked by `deps-lsp` after OSV phase-B commit (FR-010) and by `deps-cli update` when it writes it (FR-009) |
| Other older target, latest has the path | Checked by `deps-cli update` when it writes it; unchecked in the editor |
| `slsa-github-generator` workflow | Finding without SHA advice; tag updates still apply (FR-007) |

## 6. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Tag- or branch-pinned remote reusable-workflow calls reported | 100% |
| SC-002 | Findings on SHA-pinned or local calls | 0 |

## 7. Agent Boundaries

### Always
- Reuse the shared mutable-ref-pin diagnostic builder.

### Ask First
- Extending the change to step-level branch pins or pre-commit.

### Never
- Fork a separate lookup or edit path for reusable workflows; they share the step-action machinery.

## 8. See Also

- [[MOC-specs]]
- [[031-github-actions-sha-pin-diagnostic/spec]]
- PRs #2390, #2420, #2427, #2437, #2558
