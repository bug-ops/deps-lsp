---
aliases:
  - mise ecosystem
  - deps-mise
tags:
  - sdd
  - spec
  - enhancement
  - research/parity
  - ecosystem
  - priority/p2
created: 2026-12-31
status: draft
related:
  - "[[constitution]]"
  - "[[013-deno-jsr-ecosystem/spec|013 Deno/JSR]]"
  - "[[014-github-actions-ecosystem/spec|014 GitHub Actions]]"
  - "[[099-honor-native-package-manager-cooldown/spec|099 native cooldown]]"
---

# Feature: mise config files as an ecosystem

> [!info] Metadata
> **Phase**: specify (no plan or tasks yet)
> **Priority**: P2, requested by a user
> **Upstream behaviour**: verified 2026-12-31 against `jdx/mise` 2026.12.23 and https://mise.jdx.dev

## 1. Overview

### Problem Statement

[mise](https://mise.jdx.dev) declares the tools and runtimes of a project (`node = "24"`, `"npm:prettier" = "3"`) in `mise.toml` or `.tool-versions`. `deps-lsp` and `deps-cli` do not read these files, so nobody learns from them that a pin is behind, does not exist or matches nothing. mise's own `mise lsp` does schema diagnostics and key completion but never lists or resolves versions. `mise-vscode` shows outdated tools by executing `mise outdated`. Dependabot has no mise support.

### Goal

Tool versions declared for mise get the same hover, completion, inlay hints, diagnostics and update support as other dependencies, without running mise or anything from the config.

### Out of Scope

- Executing mise, plugins, hooks, tasks or templates, and fetching `include` targets.
- Schema diagnostics, key completion and tool-name completion (`mise lsp` covers them).
- Writing `mise.lock`, installing tools, and reading installed versions from disk (Q1).
- Zed extension wiring in `crates/deps-zed` (separate repository).
- Any change under `book/` outside the `tech-writer` agent.

## 2. User Stories

### US-001: See outdated tools

AS A developer with a `mise.toml` I WANT to see which tool pins are behind SO THAT I can upgrade deliberately.

```
GIVEN [tools] declares node = "22" and the newest eligible node release is 26.x
WHEN the file is opened
THEN the node entry shows an outdated hint and hover names the newest release
```

### US-002: Catch wrong pins

AS A developer I WANT unknown tools and versions that match nothing flagged SO THAT `mise install` does not fail for a teammate.

```
GIVEN [tools] declares python = "3.99"
WHEN diagnostics run
THEN the entry is reported as unsatisfiable
```

### US-003: Update in the editor or in CI

AS A maintainer I WANT a code action and `deps-cli update` to raise a pin SO THAT its written precision is kept.

```
GIVEN node = "22" is outdated
WHEN the update is applied
THEN the value becomes "26" and the rest of the file is byte-identical
```

### US-004: Stay safe and private

AS A user with private tools and templates in my config I WANT nothing executed and no private name sent to a third party SO THAT opening a repository is harmless.

```
GIVEN a version written as "{{ exec(command='id') }}"
WHEN the file is analysed
THEN nothing is executed, the entry is not evaluated and no error is reported
```

## 3. Functional Requirements

### 3.1 Files and parsing

#### FR-001

WHEN a file is a mise TOML config THE SYSTEM SHALL handle it as the `mise` ecosystem: `mise.toml`, `.mise.toml`, `mise.local.toml`, `.mise.local.toml`, `mise.<env>.toml`, `mise.<env>.local.toml`, their dot-prefixed forms, `config.toml`, `config.local.toml` and `config.<env>[.local].toml` under `mise/`, `.mise/` or `.config/mise/`, `.config/mise.toml`, `.config/mise/mise.toml`, and the `conf.d/*.toml` and `conf.d/*/mise.toml` fragments of those directories.

**Priority**: must

A `config.toml` or `conf.d` file outside those directories SHALL NOT be claimed.

#### FR-002

WHEN a file is named `.tool-versions` THE SYSTEM SHALL parse it in the same ecosystem: `tool v1 v2 ...` per line, `#` comments, a leading BOM ignored, a trailing `:` on the tool name ignored.

**Priority**: must

#### FR-003

WHEN a mise TOML file is parsed THE SYSTEM SHALL read every version declared in `[tools]`, `[tools.<name>]` and `[tasks.<name>].tools`, written as a string, an array of strings or tables, a table with `version`, `prefix`, `ref` or `path`, or dotted keys, including TOML 1.1 multi-line inline tables, with exact source ranges.

**Priority**: must

#### FR-004

WHEN `deps-cli` walks a directory THE SYSTEM SHALL discover the hidden mise files and directories of FR-001 and FR-002, as [[083-deps-cli-walk-hidden-file-manifests/spec|spec 083]] does for other ecosystems.

**Priority**: must

### 3.2 Tool identity

#### FR-005

WHEN a tool key is read THE SYSTEM SHALL classify it into a closed, typed backend: registry shorthand; `npm`, `cargo`, `pypi`/`pipx`, `go`, `gem`, `dotnet`, `github`, `aqua`, `gitlab`, `spm`; `forgejo`, `http`, `s3`, `conda`, `asdf`, `vfox`, `packslip`, `nix`, `spinel`; removed `ubi`; or custom plugin.

**Priority**: must

`core:` is stripped, the names `nodejs`, `golang` and `dotnet-core` map to `node`, `go` and `dotnet`, registry aliases (`rg`) map to their shorthand, and bracketed options and extras are not part of the name.

#### FR-006

WHEN `[tool_alias]`, `[alias]` or `[plugins]` in a config that applies to the file re-points a short name THE SYSTEM SHALL NOT check that name against the public registry's versions.

**Priority**: must

Applicable configs are read statically, with bounded reads and the shared ancestor depth limit.

#### FR-007

WHEN a tool's backend is `npm`, `cargo`, `pypi`/`pipx`, `gem`, `dotnet`, `go` or `github`/`aqua` THE SYSTEM SHALL take its versions from the existing client of that ecosystem, including the operator's registry routing and private-registry settings.

**Priority**: must

For `go:` the written value is a package path, so the containing module is located first. For `github:` and `aqua:` the offered versions are published releases, not bare tags, with mise's `v` prefix handling.

#### FR-008

WHEN a tool is a registry shorthand THE SYSTEM SHALL obtain its version list, in the list's own order and with release dates and prerelease and rolling flags, from the version source chosen in Q-A.

**Priority**: must

[NEEDS CLARIFICATION: Q-A. Which source serves registry shorthands: `mise-versions.jdx.dev`, each upstream, or a hybrid?]

**Recommendation**: `mise-versions` (`data/<tool>.toml`: keyless, ETag, covers core, aqua, vfox and other shorthands), behind a typed source setting that can disable it. Honour mise's `use_versions_host = false` and `versions_host_exclude` by treating affected tools as not evaluated. It publishes no terms, rate limit or SLA, so ask its owner before release. Upstream-per-backend would require reimplementing aqua registry rules for most of the 1055 shorthands.

#### FR-009

WHEN a tool name is a bare shorthand or alias THE SYSTEM SHALL map it to a registry entry using the mapping chosen in Q-B, and SHALL NOT send a name absent from that mapping to any third party.

**Priority**: must

[NEEDS CLARIFICATION: Q-B. Is the name mapping an embedded snapshot of the mise registry, a fetched `tools.json`, or a direct `data/<name>.toml` query without a mapping?]

**Recommendation**: an embedded snapshot generated from `registry/*.toml` (MIT), refreshed at release time. It works offline, handles aliases and acts as the privacy allow-list. A direct query leaks private plugin names.

#### FR-010

WHEN a tool uses `ubi:` THE SYSTEM SHALL report that mise removed this backend and name `github:` or `gitlab:` as the replacement.

**Priority**: should

#### FR-011

WHEN a tool's backend has no client in the current phase THE SYSTEM SHALL show hover identifying the backend and SHALL NOT report unknown, outdated or unsatisfiable for it.

**Priority**: must

### 3.3 Version requests and verdicts

#### FR-012

WHEN a version value is read THE SYSTEM SHALL classify it into a typed request: version (exact or prefix, decided against the list), `prefix:`, `latest`, alias, `ref:`/`tag:`/`branch:`/`rev:`, `path:`, `system`, `sub-N:<request>`, or templated (`{{`, `{%`, `{#`).

**Priority**: must

npm-style ranges are not requests mise accepts and SHALL NOT be interpreted as ranges.

#### FR-013

WHEN a version or `prefix:` request is evaluated against a version list THE SYSTEM SHALL resolve it as mise does: an exactly named release wins; otherwise a prefix matches only at a separator (`1.2` matches `1.2.3` and `1.2+build`, never `1.20`), and the answer is the last eligible match in the list's own order, with prereleases excluded unless the entry sets `prerelease = true`.

**Priority**: must
**Formal**: algorithm
**Formal target**: L1

#### FR-014

WHEN a request is evaluated THE SYSTEM SHALL report: **outdated** if the newest eligible release is not what the request resolves to; **unsatisfiable** if it matches no listed version; **unknown** if the source reports that the tool or package does not exist.

**Priority**: must

"Newest eligible" follows the source's order and latest mark, not the highest semver. A failed, offline or incomplete lookup yields none of the three. Unsatisfiable requires the complete version list, never a summarised subset.

#### FR-015

WHEN a request is `latest`, an alias, a git ref, `path:`, `system`, `sub-N:` or templated THE SYSTEM SHALL NOT report it outdated or unsatisfiable and SHALL NOT rewrite it.

**Priority**: must

A statically defined `[tool_alias.<tool>.versions]` alias may be shown resolved in hover. Built-in aliases such as `lts` are not resolved in the first phase.

#### FR-016

WHEN a Java request has no vendor prefix THE SYSTEM SHALL evaluate it within the configured `java.shorthand_vendor` (default `temurin`), and a vendor-prefixed request within its own vendor.

**Priority**: must

#### FR-017

WHEN one tool declares several versions THE SYSTEM SHALL evaluate each for unknown and unsatisfiable, and report outdated and offer updates only for the first (Q2).

**Priority**: should

### 3.4 LSP and CLI features

#### FR-018

WHEN a mise file is open THE SYSTEM SHALL provide hover (tool, backend, request, resolved and newest versions, release date), inlay hints, diagnostics, version completion and an update code action.

**Priority**: must

#### FR-019

WHEN `deps-cli check` or `update` processes a mise file THE SYSTEM SHALL give the same verdicts and edits as the editor, honouring `[update].ignore` and ecosystem configuration.

**Priority**: must

#### FR-020

WHEN an update is applied THE SYSTEM SHALL rewrite only the version text, keep the written precision (`24` to `26`, `1.2` to `1.5`, exact to exact), keep any `prefix:` or vendor prefix, and keep the quoting of the file format.

**Priority**: must

#### FR-021

IF a replacement version contains template syntax, or characters that cannot be written safely in that position (including whitespace or `#` in `.tool-versions`) THEN THE SYSTEM SHALL NOT offer or write it.

**Priority**: must

mise itself refuses to write templated versions, because its next run would execute them.

#### FR-022

WHEN a manifest is rewritten and a `mise.lock` variant covers it THE SYSTEM SHALL warn that the lock file is now stale.

**Priority**: must

### 3.5 Later phases

#### FR-023

WHEN a `mise.lock` variant covers the file THE SYSTEM SHALL use the locked version matching the request as the in-use version and refresh when the lock changes (lockfile formats 0 to 8; several entries per tool).

**Priority**: should (phase 2)

#### FR-024

WHEN versions are offered THE SYSTEM SHALL apply a release-age window; exact and locked versions and versions without a date are never filtered.

**Priority**: should (phase 2; the default window applies from phase 1)

[NEEDS CLARIFICATION: Q-C. When mise's `minimum_release_age` (default 24h) and the deps-lsp cooldown (default 3 days) differ, which wins?]

**Recommendation**: an explicitly configured mise value (global or per-tool, with `minimum_release_age_excludes`) wins, as in [[099-honor-native-package-manager-cooldown/spec|spec 099]]; otherwise the deps-lsp cooldown applies. mise's implicit 24h default does not shorten ours.

#### FR-025

WHEN a tool's backend maps to an OSV ecosystem THE SYSTEM SHALL check vulnerabilities per dependency: `npm`, PyPI, `crates.io`, Go, RubyGems or NuGet in phase 2; runtimes (OSV `Bitnami`, Go `stdlib`) in phase 3; otherwise none.

**Priority**: should (phase 2 and 3)

A tool without OSV coverage SHALL NOT be presented as checked and safe.

## 4. Non-Functional Requirements

### NFR-MNT-001

Backend, version request, file format and version source SHALL be exhaustive enums (no `#[non_exhaustive]`, no catch-all arm), with tool names, package names and versions as newtypes. An invalid combination, such as rewriting a templated request, should be unrepresentable.

### NFR-MNT-002

Registry, comparison and LSP logic SHALL be reused from `deps-core` and sibling ecosystem crates; anything another ecosystem also needs moves to `deps-core`. `EcosystemId::Mise` (`"mise"`) is added and every exhaustive match updated, including `deps-mcp`. A per-dependency OSV ecosystem replaces the current per-`EcosystemId` mapping only where needed. Public API breaks go under `### Breaking` in `CHANGELOG.md`.

### NFR-SEC-001

Nothing from a config is executed, rendered or fetched: no Tera (`exec()`, `env`), hooks, tasks, `[env] _.source`, plugins, `include` targets or `mise` process.

### NFR-SEC-002

A third-party version source receives only public registry shorthand names. Custom plugin names, private `github:`/`gitlab:` repositories, URLs and options are never sent to it.

### NFR-SEC-003

Hosts taken from tool keys or options pass `net_policy` and receive no credentials. Keys may embed credentials (`ubi:https://user:secret@...`), so logs, hovers and diagnostics redact them. File reads use the capped reader, and lookups per file are bounded (mise caps tool requests at 1000).

### NFR-SEC-004

New network calls use the shared HTTP client and keep post-quantum TLS. `mise-versions.jdx.dev` negotiated `X25519MLKEM768` on 2026-12-31; `github:` tools go to `api.github.com`, still classical (#2364).

### NFR-PERF-001

Handlers answer from cached state. Each distinct tool is fetched once per refresh, with conditional requests; large lists (Java has over 7000 entries) stay within cache size limits.

### NFR-REL-001

With the network off, a source failing or rate limiting, or a format change, the files still parse and no false verdict appears.

## 5. Data Model

| Entity | Description | Key attributes |
|--------|-------------|----------------|
| Tool declaration | One tool entry in one file | name, backend, section (tools or task), requests, options, ranges |
| Backend | Where versions come from | closed set of FR-005 |
| Version request | One written value | closed set of FR-012 |
| Version list | A source's ordered releases | version, date, prerelease, rolling |
| Lock entry | Phase 2 | tool, version, backend, specifiers |

## 6. Edge Cases and Error Handling

| Scenario | Expected behaviour |
|----------|--------------------|
| Invalid TOML | Parse diagnostic, no tool verdicts |
| `os`-restricted entry | Evaluated on every platform |
| Rolling `stable`, `beta`, `nightly` (rust) | Not outdated, not rewritten |
| Same tool in `mise.toml` and `.tool-versions` of one directory | `mise.toml` wins in mise; see Q3 |
| Same tool in an ancestor file | Each open file is evaluated on its own |
| Templated tool name or line in `.tool-versions` | Skipped, no error |
| Name not in the mapping and not re-pointed | No network lookup; hover says not recognised (Q4) |
| Mapped shorthand missing from the version source (404) | Exception to FR-014: not evaluated, since this is a coverage gap |
| Inline key options `tool[opt=x]` | Name classified without options; options preserved on update |
| `mise lsp` runs beside deps-lsp | No duplicate schema or key-completion output |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Syntax forms of FR-003 and FR-012 parsed with correct ranges | 100% of fixtures |
| SC-002 | Resolution agrees with `mise latest` for a fixed sample across core, aqua, npm and github tools | no unexplained difference |
| SC-003 | Processes spawned or config-supplied URLs fetched while analysing hostile fixtures | 0 |
| SC-004 | Non-public names reaching the third-party source in tests | 0 |
| SC-005 | Bytes changed by an update outside the version text | 0 |

## 8. Scope Split (recommended)

| Phase | Content | Requirements |
|-------|---------|--------------|
| 1 | `deps-mise` crate, TOML family and `.tool-versions`, registry shorthands and existing package clients, hover, hints, completion, diagnostics, update in LSP and CLI | FR-001 to FR-022 |
| 2 | `mise.lock`, mise release-age settings, OSV for package backends | FR-023 to FR-025 |
| 3 | Runtime advisories, EOL diagnostics (endoflife.date), `gitlab:` and `spm:`, idiomatic version files (`.nvmrc`, `.python-version`, `rust-toolchain.toml`, ...), tool-name completion | follow-up spec or delta |

Phase 1 is large. The plan may deliver it in two PRs: read-only features first, then writes (FR-020 to FR-022). FR-007 should confirm per backend that the sibling client gives the needed list.

## 9. Agent Boundaries

### Always
- Reuse `deps-core` and sibling clients; verify behaviour live against mise and each version source.
- Treat every config value and registry string as untrusted.

### Ask First
- Adding a dependency, contacting a new external service, or changing shared `deps-core` public API beyond NFR-MNT-002.

### Never
- Execute mise or config content, send non-public names to a third party, or hand-edit a lock file.

## 10. Open Questions

Blocking markers, with recommendations in the requirement: **Q-A** version source (FR-008), **Q-B** name mapping (FR-009), **Q-C** release-age precedence (FR-024).

Non-blocking, the recommendation stands unless overruled:

| ID | Question | Recommendation |
|----|----------|----------------|
| Q1 | Read installed versions when there is no lock, as mise would use one? | No: machine-specific and differs between editor and CI |
| Q2 | Which elements of a version array are judged outdated? | Only the first, the active one; others are often deliberate older versions |
| Q3 | Diagnose a `.tool-versions` entry shadowed by `mise.toml`? | Yes, and say in hover that it is shadowed |
| Q4 | Diagnose a bare name that is not in the mapping? | Information-level "not in the mise registry" only when no readable config re-points it; this is how typos surface |
| Q5 | Does `.tool-versions` belong to the same ecosystem (it is also asdf's)? | Yes: same names and request syntax |

## 11. See Also

- [[constitution]]
- [[MOC-specs]]
- [[013-deno-jsr-ecosystem/spec|013 Deno/JSR]] — precedent for one manifest with mixed sources
- [[014-github-actions-ecosystem/spec|014 GitHub Actions]] — git release pins
- [[068-cli-update-subcommand/spec|068 deps-cli update]]
- [[099-honor-native-package-manager-cooldown/spec|099 native cooldown]]
- Issue #708 lists tool-version pins as tier 3 "EOL diagnostics"; this spec supersedes that framing
- https://mise.jdx.dev/configuration.html and https://mise.jdx.dev/dev-tools/versions.html
