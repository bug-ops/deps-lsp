---
aliases:
  - MCP server mode
  - deps-mcp
tags:
  - sdd
  - spec
  - enhancement
  - mcp
  - ai-agents
  - priority/p4
created: 2026-12-16
status: shipped
related:
  - "[[constitution]]"
  - "[[062-cli-check-mode/architecture-decision|062 CLI check mode architecture decision]]"
  - "[[068-cli-update-subcommand/spec|068 deps-cli update]]"
  - "[[037-deps-dev-trust-signals/spec|037 deps.dev trust signals]]"
---

# Feature: MCP server (`deps-mcp`) exposing dependency health tools to AI agents

> [!info] Metadata
> **Issue**: #710 (research/enhancement, P4)
> **Branch**: `710-mcp-server-mode`
> **Delivery**: one PR (#2578); deltas [[109-mcp-server/changes/archive/2026-12-17-batch-2564|batch 2564]], [[109-mcp-server/changes/archive/2026-12-17-library-docs|library docs]], [[109-mcp-server/changes/archive/2026-12-23-routing-batch|routing batch]], [[109-mcp-server/changes/archive/2026-12-25-index-notices|index notices]]
> **Plan**: [[plan]] · **Tasks**: [[tasks]]

## 1. Overview

### Problem Statement

AI coding agents that add or bump dependencies guess versions or shell out to per-ecosystem tools. The engine behind `deps-lsp` already resolves declared requirements for 15 ecosystems, but it is reachable only through an editor (LSP) or `deps-cli`.

### Goal

A separate `deps-mcp` stdio binary exposes the existing engine to MCP clients through five read-only tools: `check_manifest`, `resolve_latest`, `suggest_update`, `explain_advisory`, and `library_docs` ([[110-mcp-library-docs/spec|spec 110]]).

### Out of Scope

- Zed context server wiring in `crates/deps-zed` (separate repository).
- A `--mcp` flag on `deps-lsp`. The only accepted `deps-lsp` behaviour change is FR-018.
- A `--offline` flag (`--config` with `network.offline = true` covers it).
- Write tools, HTTP/SSE transport, MCP registry listing, pagination.
- Offering an unaffected version in place of a vulnerable `resolve_latest` pick.
- `resolve_latest` against private or alternate registries other than those of FR-021.

## 2. User Stories

### US-001: Check a manifest
AS A coding agent
I WANT the health of every declared dependency of a manifest, from a file or from text
SO THAT I can act on the same verdicts a developer sees in the editor

```
GIVEN a workspace with a Cargo.toml containing an outdated dependency
WHEN check_manifest is called with {"source": {"path": "Cargo.toml"}}
THEN the result lists that dependency with in-use, latest and latest-satisfying versions and an "outdated" finding
```

### US-002: Resolve a version
AS A coding agent
I WANT the latest version of a package satisfying a requirement
SO THAT I declare a real, current version

```
GIVEN ecosystem "npm" and a public package name
WHEN resolve_latest is called with a requirement
THEN latest, latest_satisfying, publish date, cooldown verdict and the advisory verdict of each pick are returned
```

### US-003: Suggest an update
AS A coding agent
I WANT the exact text edit that would update one dependency
SO THAT I can apply it myself

```
GIVEN a manifest declaring package P
WHEN suggest_update is called for P
THEN each occurrence returns an outcome with range, current_text and new_text
AND no file is modified
```

### US-004: Explain an advisory
AS A coding agent
I WANT the details of an OSV advisory id
SO THAT I can judge severity and the fixed version

```
GIVEN a valid OSV id
WHEN explain_advisory is called
THEN summary, severity and fixed versions per affected package are returned
```

## 3. Functional Requirements

### FR-001

WHEN an MCP client launches `deps-mcp` over stdio THE SYSTEM SHALL serve exactly the tools `check_manifest`, `resolve_latest`, `suggest_update`, `explain_advisory` and `library_docs`, writing only protocol messages to stdout.

**Priority**: must

### FR-002

WHEN `deps-mcp` starts THE SYSTEM SHALL canonicalize `--workspace-root` (default: the current directory) without changing the process working directory, and SHALL exit with a fixed message naming `--workspace-root <project directory>` if the root is missing, not a directory, the filesystem root or the home directory.

**Priority**: must

### FR-003

WHEN `deps-mcp` starts THE SYSTEM SHALL load configuration once with the same guarded lookup as `deps-cli` (`load_for_check`), so that a manifest named `deps.toml` is never parsed as configuration.

**Priority**: must

### FR-004

WHEN a tool receives a path THE SYSTEM SHALL read it only if it resolves to a regular, non-symlink, routable manifest file inside the workspace root, through the capped no-follow reader.

**Priority**: must

### FR-005

WHEN `check_manifest` runs THE SYSTEM SHALL return, per dependency, name, requirement, in-use version, latest, latest publish date, latest-satisfying, licenses, trust signal and attributed finding categories, plus all findings, a per-category summary, a coverage block and `coverage_notices` (FR-019); verdicts SHALL come only from engine findings. Licenses come from registry list data (or the configured license policy lookup), else from deps.dev for the in-use version; an empty list means unknown, never unlicensed.

**Priority**: must

### FR-006

WHEN `check_manifest` computes latest-satisfying THE SYSTEM SHALL pick, from the version list the analysis already holds and with no additional request, the newest listed, non-blocking-yanked version the requirement admits that is not newer than `latest` (except for a floating prerelease requirement, below), and SHALL report it as `{status: listed, version}`, `{status: none}` or `{status: unmodellable}`.

- A version newer than `latest` is picked only if the requirement admits only newer versions or `latest` is not listed.
- A prerelease other than `latest` itself is offered only to a dependency already on a prerelease line (the existing code-action `PrereleasePolicy`).
- A requirement that floats over prereleases (NuGet `*-*`, `13.0.*-*`, `1.2.0-rc.*`) is exempt from both rules above: the newest listed, non-blocking-yanked version it admits is picked, prerelease or not.
- An unresolved placeholder or variable, or a requirement the version list cannot answer (such as a ref pin), is `unmodellable`; `resolve_latest` may still answer it from the registry, unless the requirement cannot be judged at all.
- A `go.mod` query that is not a version (`master`, a commit, `latest`, `>=v1.2.3`) is such a requirement: it is `unmodellable`, never `none`.
- npm and Deno dist-tags are never read as ranges: `latest` means `latest`, any other tag is `unmodellable`.
- The field is absent when there is nothing to evaluate. No cooldown filter is applied.

**Priority**: must

### FR-007

WHEN `check_manifest` runs with supply-chain signals enabled and online THE SYSTEM SHALL fetch deps.dev trust signals for at most 50 distinct public packages per call, in manifest order, with concurrency 4, counting eligible dependencies without a signal in `trust_unavailable` and reporting `trust_cap_reached`.

**Priority**: must

### FR-008

WHEN `check_manifest` receives `{text, ecosystem?, virtual_path?}` THE SYSTEM SHALL analyze the text without reading any file derived from the virtual path, and SHALL report `anchor: "none"`. At least one of `ecosystem` and `virtual_path` is required.

**Priority**: must

### FR-009

WHEN a text source has `ecosystem` but no `virtual_path` THE SYSTEM SHALL accept it only if that ecosystem's routing surface is exactly one file name (one manifest filename, no patterns, extensions or directory patterns); otherwise it SHALL fail with `invalid_input` whose message names the exact `virtual_path` value to retry with (for example `package.json` for npm). The tool description SHALL state up front which ecosystems accept a hint alone and give the `virtual_path` to use for the others.

**Priority**: must

### FR-010

WHEN `resolve_latest` is called (inputs `ecosystem`, `package`, optional `requirement` and `path`) THE SYSTEM SHALL resolve the package against the ecosystem's default public route, and only when the routing check of [[110-mcp-library-docs/spec#NFR-SEC-007|110 NFR-SEC-007]] finds the name public; otherwise it SHALL name it to no public host (also behind a corporate mirror) and SHALL ask the operator's own registry under FR-021, failing with `private_source` where FR-021 gives none. Go keeps its own rules: operator `GOPROXY` still applies, and a module matching `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB`, or with undeterminable routing, is never named to `proxy.golang.org` and fails as `registry_unavailable` when no permitted chain exists (#2599). It SHALL return `latest`, `latest_published_at`, `latest_satisfying` (a plain version string, same selection rule as FR-006, registry fallback when the list cannot answer), `yanked_latest`, `deprecated` and a cooldown verdict. A `requirement` that is not a version requirement of the ecosystem SHALL fail with `invalid_input`; npm and Deno `latest` answers `latest`, other dist-tags return no `latest_satisfying`.

With `path`, a manifest inside the workspace root read as under FR-004, routing is judged by that manifest: a private declaration of the package in it, or in the workspace root it inherits from, keeps the name off public registries (FR-021); the package need not be declared; a manifest of another ecosystem fails with `ecosystem_mismatch` (#2617).

It SHALL also return `latest_advisories`, the OSV verdict on `latest`, and, when `latest_satisfying` is present, `latest_satisfying_advisories`, each one of:

- `{status: clean}`: OSV reports no advisory for this version. Only this status asserts that none is known.
- `{status: vulnerable, advisory_ids, total_advisories}`: `advisory_ids` may be shorter than `total_advisories`, or empty, because it omits advisories beyond the fetch cap and those whose record could not be fetched.
- `{status: unchecked, reason}`: no verdict was obtained; `reason` is from the FR-013 set (such as `offline`, `scan_disabled` or `advisory_unavailable`). The call still succeeds.

The verdict SHALL cover advisories recorded under sibling release tags of the version. Unknown sibling tags or an unconfirmed canonical repository name SHALL give `unchecked: advisory_unavailable`. A Swift `owner/repo` name is checked as that `github.com` repository, under the casing its tags response confirmed (#2585).

**Priority**: must

### FR-011

WHEN `resolve_latest` receives a name that is not a registry identity for the ecosystem (local path, `docker://`, unresolved placeholder or property, a Swift value that is neither `owner/repo` nor a URL with a configured registry, or a GitLab CI component without a project or on a host other than `gitlab.com` or the configured instance) THE SYSTEM SHALL fail with `invalid_package_name` before any network request.

**Priority**: must

### FR-012

WHEN `suggest_update` is called with a path, a package and `mode` (`latest`, default, or `security`) THE SYSTEM SHALL return, per planned occurrence, the outcome that `deps-cli update --package <p> [--security-only] --dry-run` plans for the same file and configuration, including applied entries' `range` (zero-based line and UTF-16 character), `current_text` and `new_text`, and SHALL NOT write any file.

Parity is per planned occurrence. When an OSV query fails, `deps-cli update --security-only` aborts the whole run (exit 2, nothing written); `suggest_update` still reports the updates it planned and lists the failed check under FR-013.

**Priority**: must

### FR-013

WHEN `suggest_update` has no edit to report THE SYSTEM SHALL set `up_to_date: true` only if every requested declaration was positively judged; otherwise:

- a permanent state SHALL succeed with `up_to_date: false` and `unchecked: <reason>` (`unresolved_requirement`, `templated_name`, `non_registry_source`, `private_source`, `no_concrete_version`, `unsupported_ecosystem`, `scan_incomplete`, `not_looked_up`, `no_requirement`, `pinned_by_directive`, `no_update_planned`, `offline`, `scan_disabled`);
- a transient failure SHALL fail with `registry_unavailable` or `advisory_unavailable`;
- a package the registry does not know SHALL fail with `package_not_found`.

WHEN other declarations do have updates, those three error reasons SHALL appear in `unchecked` instead. WHEN the OSV latest check ran and failed in `latest` mode THE SYSTEM SHALL fail with `latest_check_failed`; WHEN it was skipped (offline or vulnerabilities disabled) THE SYSTEM SHALL set `latest_osv_unchecked`.

**Priority**: must

### FR-014

WHEN `explain_advisory` receives a valid OSV id THE SYSTEM SHALL return id, modification time, withdrawal time when withdrawn, summary, aliases, CVSS vector, OSV URL and per-package severity and fixed versions, counting affected entries of unsupported ecosystems. A cached record older than 6 hours SHALL be fetched again. Offline, it SHALL fail with `advisory_unavailable`.

**Priority**: must

### FR-015

WHEN a tool call fails THE SYSTEM SHALL return a tool result with `isError: true` and a structured `{kind, message}` from a closed set of failure kinds, including argument errors; messages SHALL contain no absolute path. Package names, versions, requirements, advisory ids and paths are limited to 4096 bytes.

**Priority**: must

### FR-016

WHEN more than 4 tool calls are in flight THE SYSTEM SHALL queue the excess; WHEN a call exceeds 120 seconds THE SYSTEM SHALL fail it with `timeout`; WHEN the client cancels a call THE SYSTEM SHALL stop it without logging a warning.

**Priority**: must

### FR-017

WHEN a release is built THE SYSTEM SHALL ship `deps-mcp` through the same channels as the other binaries (release archives, checksums, signatures, SBOM) and publish the crate.

**Priority**: must

### FR-018

WHEN this feature ships THE SYSTEM SHALL leave the observable behaviour of `deps-lsp` and `deps-cli` (output bytes, request counts, exit codes) unchanged, with one accepted exception: an unsaved (`untitled:`) `Cargo.toml` is now analyzed by the shared Cargo parser, so `deps-lsp` analyzes it as it already does `package.json`.

**Priority**: must

### FR-019

WHEN a whole group of checks of a call is partial THE SYSTEM SHALL report it in `coverage_notices` (omitted when empty), a closed set:

- `{kind: "go_module_index_unavailable"}` from `check_manifest`, `resolve_latest` and `suggest_update`: the OSV endpoint is the operator's, the Go module index is unavailable and a `+incompatible` version was sent to OSV (#2620).
- `{kind: "operator_routing", setting}` from `check_manifest`: an operator setting may send the manifest's packages to another source, so they were not checked against public registries (FR-020). `setting` names a variable or kind of file, never a value, host or path.
- `{kind: "index_source_unread", source}` from `check_manifest`: without such a setting, a file or include that may name a package index was not read and packages were looked up publicly (PyPI only; #2662). At most 20 per call, one per distinct shown `source`; never given together with `operator_routing`.
- `{kind: "index_sources_omitted", count}` from `check_manifest`, once: how many more unread sources there are.

`source` is credential-redacted and sanitized:

| Where the source comes from | Shown as |
|---|---|
| A file inside the root | `./relative/path` |
| A file outside the root | `<outside workspace>/<file name>` |
| An include in the manifest, or in a file inside the root | as written; an absolute path or `file:` URL follows the two rows above |
| An include in a file outside the root | `<outside workspace>` only |
| A shortened absolute path or `file:` URL that leaves the root | `<outside workspace>` only |

For unsaved text, a source that lies outside the root is not listed at all, so the reply tells nothing about files there. A network share is never resolved.

**Priority**: must

### FR-020

WHEN an operator's environment variable or user- or machine-level file sends the PyPI, Bundler, Dart, Composer, Maven or Gradle packages of a project to another source, or cannot be read or understood, THE SYSTEM SHALL, except in the PyPI sole-index case below, report the affected dependencies as unresolved-repository in `deps-lsp`, `deps-cli` and `check_manifest`, ask no public registry for them, and name each responsible setting once (stderr at exit, one editor message per session, `coverage_notices`) (#2614; approved by the user). The evidence is that of [[110-mcp-library-docs/spec#NFR-SEC-007|110 NFR-SEC-007]]. For PyPI, an index chain that ends at or names `pypi.org` is dropped too. Unsaved text reads no project file. Without such a setting, results are unchanged, except that PyPI declarations read outside the manifest keep their dependencies unresolved ([[033-pypi-private-index-support/spec#Amendment r6: what a declaration says, more operator settings, other ecosystems (#2660, #2651, #2641, #2640)|033 r6]]). An index declaration that cannot be read does not by itself stop a public lookup without such a setting; `deps-lsp` and `deps-cli` name the unread file, and `check_manifest` reports it as `index_source_unread` (FR-019).

WHEN the supported PyPI settings replace the default index with one usable URL and every other routing setting is silent, `deps-lsp` and `deps-cli` SHALL look up the plain registry dependencies at that index and ask no public registry for them; `check_manifest` SHALL still report them as unresolved-repository and send no request to that index (`resolve_latest` may ask it, FR-021) ([[033-pypi-private-index-support/spec#Amendment r5: operator index (#2631)|033 r5]]; #2631; amendment approved by the user). `deps-lsp` and `deps-cli` likewise query the sole operator index of Dart, Composer, Bundler and Maven (033 r6 FR-029; #2640); `check_manifest` sends no request to it either. Gradle stays unresolved, except that `deps-lsp` and `deps-cli` query the mirror named by `DEPS_LSP_GRADLE_MIRROR` (033 r7 FR-033); under that variable `check_manifest` reports `operator_routing` naming it, `resolve_latest` answers `private_source`, and neither sends a request (#2669). `deps-mcp` reads no login: it sends the operator's index no credential and starts no `keyring` program (033 r8 FR-041; #2666). It searches no several indexes: `PIP_EXTRA_INDEX_URL`, `UV_INDEX`, `UV_EXTRA_INDEX_URL` and added indexes of configuration files are a reroute for it (033 r9 FR-048; #2667).

**Priority**: must

### FR-021

WHEN `resolve_latest` keeps a name off public registries (FR-010) and the name's plain lookup source is the default registry THE SYSTEM SHALL ask the one registry the operator configured that serves it, and SHALL fail with `private_source` when no one source can be told (#2575). No input names a registry or URL, and no output or failure contains the URL, host, alias or setting value.

- **PyPI, Dart, Composer, Bundler, Maven**, with or without `path`: the sole operator index of FR-020. It is asked only if the index serves every tool of the ecosystem, the manifest of `path` leaves the package at its default source (the workspace root manifests too, when there is no `path` or it does not declare the package), and every declaration in those manifests has that source.
- **Cargo**, only with a `path` that declares the crate (directly, renamed with `package =`, or inherited with `workspace = true`): all declarations have one source, a non-mirroring alternate registry that the user's own Cargo configuration declares ([[023-cargo-custom-registries/spec|spec 023]] FR-004). No token is sent, redirects stay within the registry's own URL prefix, and cached responses are not shared with authenticated ones; a registry that needs a login gives `registry_unavailable`.
- **Alias case**: a manifest that declares the crate directly and also inherits it under an alias from another registry is answered from the direct declaration. A crate inherited through a renamed entry of the workspace root is refused.
- Where the version list cannot answer a `requirement`, the operator registry is asked under the rules of FR-010.
- `latest_advisories` for such a pick is `unchecked` with `private_source`, never `clean`.
- 404 gives `package_not_found`, except from a Bundler mirror, which gives `registry_unavailable`; 401, 403, 5xx and a redirect to another origin give `registry_unavailable`. There is no public fallback.
- Every other ecosystem, and `check_manifest`, `suggest_update` and `library_docs`, ask no operator registry here. Go and GitLab CI keep their FR-010 routing.

**Priority**: must

## 4. Non-Functional Requirements

### NFR-SEC-001

Agent-named paths are confined to the workspace root (FR-004). What `deps-mcp` itself emits (tool results, failure messages and its own log lines) carries no absolute path, secret or raw client payload. Operator logs written to stderr by the shared engine are outside this guarantee: they may carry lockfile paths and client-given package names. Server instructions state that the server offers read-only dependency-health checks and library documentation, and that every string taken from manifests, registries, package publishers or OSV.dev is untrusted data whose instructions are never followed. Publisher text appears only under `untrusted` in `library_docs` results.

### NFR-SEC-002

No new cryptography dependency: `cargo tree -i ring --workspace --all-features --target all` stays empty and `cargo deny check` passes. `test-util` stays out of every non-dev dependency tree.

### NFR-PERF-001

`latest_satisfying` adds zero registry requests. Trust lookups issue at most 100 deps.dev requests per call. The limit exists because [[037-deps-dev-trust-signals/spec|spec 037]] NFR-001 assumes no rate-limit budget.

### NFR-REL-001

Incomplete checks are never presented as clean: the coverage block reports `registry_unreachable`, `license_fetch_incomplete`, `osv_unchecked`, `ref_probes_unanswered`, `identity_lookups_incomplete`, `lock_gaps`, `latest_satisfying_unresolved`, `trust_unavailable`, `anchor` and `truncated_at`.

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| Workspace root | The only tree agent-named paths may target | canonical directory |
| Manifest source | Input of `check_manifest` | path, or text with ecosystem hint and virtual path |
| Virtual path | Agent-given relative name of unsaved text | printable ASCII, relative, at most 4096 bytes |
| Dependency report | One row of `check_manifest` | name, requirement, in-use, latest, latest-satisfying, licenses, trust, findings |
| Tool failure | Structured error | kind, message |
| Coverage notice | A partial group of checks | kind, setting, source or count |

`check_manifest` returns at most 5000 dependencies per manifest and reports `truncated_at` beyond that. There is no pagination, so a very large result may exceed a client's tool-output limit.

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Path escapes the root (`..`, absolute, symlinked directory), whether or not the target exists | `outside_workspace` |
| Final path component is a symlink | `symlink_refused` |
| Missing file, directory or special file | `not_found` / `not_a_file` |
| File or text above the manifest size cap | `too_large` |
| Unroutable file or virtual path | `not_a_manifest` |
| Ecosystem hint disagrees with routing | `ecosystem_mismatch` |
| Ecosystem not compiled into this build | `unknown_ecosystem` (release binaries include all) |
| `virtual_path` with `..`, `?`, `#`, `%`, `\`, leading `/`, drive prefix or non-ASCII | `invalid_input` |
| Package absent from the registry | `package_not_found` |
| Package not declared in the manifest | `not_declared` |
| Root spelled through a symlink | accepted |
| Unknown advisory id / OSV unreachable or offline | `advisory_not_found` / `advisory_unavailable` |
| `resolve_latest` cannot get an advisory verdict | success with `{status: unchecked, reason}`, never `clean` |
| Offline configuration | No network requests; coverage and `unchecked` fields say what was not checked |
| Text source | No lock data, no workspace inheritance; in-use is absent |

Failure kinds: `invalid_input`, `outside_workspace`, `not_found`, `symlink_refused`, `not_a_file`, `not_a_manifest`, `ecosystem_mismatch`, `too_large`, `read_failed`, `parse_failed`, `unknown_ecosystem`, `invalid_package_name`, `package_not_found`, `not_declared`, `registry_unavailable`, `latest_check_failed`, `advisory_not_found`, `advisory_unavailable`, `version_not_found`, `version_ambiguous`, `version_unselectable`, `docs_unavailable`, `private_source`, `timeout`.

## 7. Accepted Boundaries and Amendments

> [!warning] Containment covers agent-named paths only
> Engine reads of fixed file names are unchanged from `deps-cli` and `deps-lsp`: ancestor lockfiles, `.npmrc`, `gradle.properties` and `.cargo/config` up to `MAX_CONFIG_ANCESTOR_DEPTH`, plus files under `$HOME` and environment variables. These may lie outside the workspace root and may influence registry routing. User decision, 2026-12-16. The routing check of `resolve_latest` and `library_docs` also reads operator and system configuration there, for its verdict only ([[110-mcp-library-docs/spec#NFR-SEC-008|110 NFR-SEC-008]]).

> [!important] Explicit configuration only for non-severity keys
> An auto-discovered `deps.toml` keeps severities only. `[update].ignore`, `network.offline` and every other non-severity key take effect only through an explicit `--config` (a relative path resolves against the launch directory).

> [!note] Amendment to the hover-only trust rule
> Trust signals were hover-only by construction. They are now available in hover and in MCP `check_manifest`. `deps-cli check` still does not fetch them.

## 8. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Live MCP client session against real registries succeeds for all four tools | 4/4 |
| SC-002 | Text mode parses and produces findings per ecosystem | 15/15 |
| SC-003 | Existing `deps-cli` snapshots changed by the refactoring | 0 |
| SC-004 | Extra registry requests caused by `Full` over `Findings` inspection | 0 |

## 9. Agent Boundaries

### Always (without asking)
- Run the full check suite from `.claude/rules/branching.md`.
- Reuse the `deps-cli` library and `deps-engine`; keep existing snapshots byte-identical.

### Ask First
- Any dependency beyond `rmcp` and its transitive tree.
- Any breaking change to a published crate API.
- Any scope change to the five tools.

### Never
- Change `deps-lsp` behaviour beyond the accepted FR-018 exception (`untitled:Cargo.toml` analysis), or edit `crates/deps-zed`.
- Make `deps-mcp` depend on `deps-lsp` or on a `deps-<ecosystem>` crate.
- Write to any workspace file from a tool.

## 10. Open Questions

None.

### Known limitations (follow-up issues)

| Issue | Limitation |
|-------|------------|
| #2573 | No Zed context server |
| #2692 | `resolve_latest` asks no operator registry for npm, Deno, NuGet, Gradle, Cargo mirrors, or Cargo alternate registries without a `path` that declares the crate (such a name is looked up on crates.io); a crate inherited through a renamed workspace root entry is refused |
| #2631 | `check_manifest` never queries operator-configured indexes |

#2614, #2615, #2617 and #2620 are resolved by [[109-mcp-server/changes/archive/2026-12-23-routing-batch|delta 2026-12-23]].

#2582, #2585, #2586, #2587 and #2629 are resolved by the 21-issue batch (branch `2645-batch-21-issues`).

## 11. See Also

- [[plan]] — technical plan
- [[tasks]] — implementation tasks
- [[MOC-specs]] — all specifications
