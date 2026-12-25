---
aliases:
  - MCP server plan
tags:
  - sdd
  - plan
  - mcp
created: 2026-12-16
status: shipped
related:
  - "[[109-mcp-server/spec|spec]]"
  - "[[constitution]]"
---

# Technical Plan: MCP server (`deps-mcp`)

> [!info] References
> **Spec**: [[109-mcp-server/spec|spec]]. This plan resolves open question O-2 of [[062-cli-check-mode/architecture-decision]] section 6: a separate binary.

## 1. Architecture

### Approach

A new adapter crate `crates/deps-mcp` (binary plus thin library for in-process tests) over the `deps-cli` library, `deps-engine` and `deps-core`. The analyze, diagnose, plan, config and walk pipeline is already in the `deps-cli` library, so it is reused through additive seams. Moving it into `deps-engine` is rejected (churn and breaks).

```mermaid
graph TD
    MCP[deps-mcp] --> CLI[deps-cli lib]
    MCP --> ENG[deps-engine]
    MCP --> CORE[deps-core]
    CLI --> ENG
    ENG --> ECO[deps-ecosystem crates]
    ECO --> CORE
```

### Key Design Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Binary | separate `deps-mcp` | an LSP adapter must not host an MCP adapter |
| SDK | `rmcp` 3.13, `default-features = false`, `server`, `macros`, `transport-io` | no TLS or crypto pulled in; 3.14+ is blocked by `global-min-publish-age` |
| Working directory | never mutated; `walk_from` takes the bound | in-process tests do not depend on process cwd |
| Update parity | shared `update::run` seam | gates and target-probe replan (#2422) must not be copied |
| Unsaved text | opaque `untitled:` URI | no manifest-anchored disk read is possible (`to_file_path` errs; lockfile resolution rejects non-`file:`, #1084/#1090) |
| latest-satisfying | free `lsp_helpers::latest_satisfying` over cached `PackageVersions` | zero requests, one rule for both tools, `deps-cli check` unchanged |

## 2. Project Structure

```
crates/deps-mcp/            new
  src/{main.rs,lib.rs,cli.rs,workspace.rs,server.rs,failure.rs,tools/}
  tests/
crates/deps-cli/src/        runtime.rs, update/run.rs (new); walk.rs, config.rs, analyze.rs, report.rs, format/json.rs, main.rs
crates/deps-core/src/       osv/, deps_dev/mod.rs, ecosystem.rs, fs_probe.rs, lsp_helpers/{formatter.rs,prerelease.rs,requirement_shape.rs}
crates/deps-<ecosystem>/src/  formatter.rs (identity and requirement-shape overrides); gitlab-ci, swift ecosystem.rs; cargo parser.rs
.github/workflows/{ci.yml,release.yml}, .github/codecov.yml
```

`deps-mcp` features: the 15 ecosystem features forwarding `deps-cli/<name>` (default on), `test-util = ["deps-cli/test-util"]` (non-default). `publish = true`. `#![deny(clippy::print_stdout, clippy::print_stderr)]`. The `deps-engine` `lib.rs` doc line naming adapters is updated. `scripts/publish-crates.sh` needs no edit (topological order).

## 3. Key Types

| Type | Crate | Meaning |
|------|-------|---------|
| `WorkspaceRoot` | deps-mcp | canonical directory for which `ClaimBound::new` is `Some` |
| `WorkspacePath` | deps-mcp | proof a path passed containment; holds canonical and display path |
| `VirtualPath` | deps-mcp | raw printable-ASCII relative path with its checked URI |
| `ManifestSource` | deps-mcp | `Path { path }` or `Text { text, ecosystem?, virtual_path? }` |
| `EcosystemParam` | deps-mcp | serde newtype over `EcosystemId`; schema enum from `EcosystemId::ALL` |
| `UpdateMode` | deps-mcp | `Latest` or `Security` |
| `FailureKind` | deps-mcp | exhaustive enum of the kinds in spec section 6 |
| `ManifestLocation<'a>`, `UnsavedManifest` | deps-cli | `File(&Path)` or `Unsaved` (opaque URI plus display path) |
| `InspectDepth` | deps-cli | `Findings` or `Full` |
| `ManifestInspection`, `DependencyFacts` | deps-cli | check result plus per-dependency view; private fields, getters, `#[non_exhaustive]` |
| `PlanRequest`, `GatedAnalysis`, `CheckedPlan`, `PlanGate` | deps-cli `update::run` | shared update pipeline |
| `StartupWarning` | deps-cli `runtime` | warning returned instead of printed |
| `LatestSatisfying` | deps-core | `Listed(ConcreteVersion)`, `NoneListed`, `Unmodellable`; wire `{status: listed, version}`, `{status: none}`, `{status: unmodellable}` |
| `RegistryLookup` | deps-core | registry name and `DependencySource` that `resolve_latest` queries |
| `PackageVersions::prereleases` | deps-core | registry-classified prereleases, filled by the engine |
| `AdvisoryLookup`, `AdvisoryRecord`, `AffectedPackage` | deps-core | advisory by id |
| `RecordFetch` | deps-core (private) | `Found`, `NotFound`, `Failed` |

## 4. API Design

### Tools

| Tool | Input | Output |
|------|-------|--------|
| `check_manifest` | `{source}` | `{manifest, ecosystem, dependencies[{name, requirement?, in_use?, latest?, latest_published_at?, latest_satisfying?{status, version?}, licenses[], trust?{scorecard?{score, self_reported}, provenance?}, findings[]}], findings[], summary{}, coverage{}, coverage_notices?}` |
| `resolve_latest` | `{ecosystem, package, requirement?, path?}` | `{latest?, latest_published_at?, latest_satisfying?, yanked_latest, deprecated?, cooldown, latest_advisories, latest_satisfying_advisories?, coverage_notices?}`; an advisory check is `clean`, `vulnerable{advisory_ids, total_advisories}` or `unchecked{reason}`; cooldown is `not_evaluated`, `cleared`, `blocked{by, newest}` or `native_held{newest}` |
| `suggest_update` | `{path, package, mode?}` | `{up_to_date, unchecked?, updates[{outcome, ...}], target_probes_unanswered, latest_osv_unchecked}`; outcome is `applied{target, range, current_text, new_text}`, `applied_via_lockfile`, `skipped{reason, target?}`, `requires_lockfile_update{target?}` or `unfixable{reason}`, each with `advisory_ids` and `cooldown_fallback?` |
| `explain_advisory` | `{id}` | `{id, modified, withdrawn?, summary?, aliases[], cvss?, osv_url, affected[{ecosystem, name, severity, fixed[]}], unsupported_affected}` |

Inputs use `deny_unknown_fields`. Outputs derive `Serialize` and `JsonSchema` (`#[schemars(crate = "rmcp::schemars")]`); every `Option` field has `skip_serializing_if = "Option::is_none"`, otherwise the output schema marks it required. Verify `Parameters`, `Json` and `tool_router` against the locked `rmcp` source.

### resolve_latest identity

The provided method `Ecosystem::registry_lookup(name)` yields the name and source, `DependencySource::Registry` by default, with `SelectionContext::none()`. GitLab CI overrides it to an alternate source with a Releases route; Swift overrides it for registry identities.

| Ecosystem | Identity | Route |
|-----------|----------|-------|
| cargo | crate name | crates.io |
| npm | (scoped) name | npm registry |
| deno | `@scope/name` | JSR or npm per the deno registry |
| pypi | name | PyPI |
| go | module path | GOPROXY chain |
| bundler | gem name | rubygems.org |
| dart | package name | pub.dev |
| maven, gradle | `group:artifact` | default repositories |
| composer | `vendor/pkg` | Packagist |
| nuget | id | nuget.org |
| swift, github-actions, pre-commit | `owner/repo` | GitHub tags |
| gitlab-ci | `[host/]group/project/component` (a first segment with a dot is the host) | project Releases on `gitlab.com` or the configured `registries.gitlab_instance_host`; other hosts rejected |

### Text input

`VirtualPath::parse` accepts printable ASCII (0x21-0x7E) only and rejects `?`, `#`, `%`, `\`, a leading `/`, a drive prefix, empty, `.` and `..` segments, NUL and more than 4096 bytes. The URI is `Url::parse("untitled:{raw}")`, never percent-encoded, and the constructor requires `uri.path() == raw`. Routing is `registry.for_uri(&uri, None)`. Text is capped at `MAX_MANIFEST_FILE_SIZE` UTF-8 bytes. Audit every use of `uri.path()` as a filesystem path.

Hint-only sources follow the trait-derived rule of FR-009 (the server computes it from the trait; the tool description and the acceptance test list the result). It yields:

| Accepts a hint alone | Needs `virtual_path` |
|----------------------|----------------------|
| cargo, go, bundler, dart, maven, composer, swift | npm, deno, pypi, gradle, nuget, github-actions, gitlab-ci, pre-commit |

The retry value named in the error is the ecosystem's primary manifest form, e.g. `package.json`, `deno.json`, `pyproject.toml` or `requirements.txt`, `build.gradle.kts`, `project.csproj`, `.github/workflows/ci.yml`, `.gitlab-ci.yml`, `.pre-commit-config.yaml`.

## 5. Runtime and Integration

- `deps-mcp` flags: `--workspace-root`, `--config`.
- Startup: validate root, make `--config` absolute, `load_for_check(config, check_config_lookup([root], bound))`, build runtime handles, send `StartupWarning`s to tracing on stderr. `load*` warnings stay `eprintln!` with the `deps-cli:` prefix (protocol-safe).
- Tracing goes to stderr through `runtime::sanitizing_field_format`, default filter `warn`. `ServerInitializeError` is logged as a fixed message (its `Display` echoes the client payload).
- ServerInfo: name `deps-mcp`, version `CARGO_PKG_VERSION`, instructions per NFR-SEC-001.
- Concurrency semaphore 4; 120 s deadline; `select!` on `RequestContext::ct.cancelled()` returns an `Ok` placeholder (an `Err` is logged at warn).
- At EOF: `service.waiting()`, then `flush_disk_cache` and the egress notice.
- Path pipeline: `WorkspacePath::resolve`, then `walk_from` with `GitignorePolicy::Ignore` and `SymlinkPolicy::Skip` must yield exactly one manifest and no unrecognized, broken, ignored or error entries (same predicate as `plan_and_apply_update`), then `fs_probe::read_to_string_capped_no_follow` in `spawn_blocking`.

## 6. Security

- Containment and its accepted boundary: spec sections 6 and 7. Residual race (directory swapped between canonicalize and open) is documented; the open is `O_NOFOLLOW`.
- Advisory text fields pass `redact::sanitize_invisible`; names and requirements in outputs are redacted as in `deps-cli`.
- deps.dev targets are built only by `DepsDevScope::target`, so private, git and path sources never reach it.
- PQC: no new TLS or crypto; egress stays on `reqwest` plus `rustls` with `aws-lc-rs`.

## 7. Testing Strategy

| Level | What to Test |
|-------|--------------|
| Unit | containment, `VirtualPath`, hint-only rule over `EcosystemId::ALL`, `latest_satisfying`, advisory TTL, name validators |
| Integration (mockito) | in-process server over `tokio::io::duplex`; equal registry hit counts for `Findings` and `Full`; one resolve case per identity row; text mode for all 15 ecosystems; no lock data for text with a sibling lock present |
| Parity | `deps-cli` snapshots byte-identical; `suggest_update` equals `update --dry-run`; existing single-flight tests (#1535, #1539) unchanged |
| Live | real MCP client against real registries (live-tester) |

## 8. Performance Considerations

latest-satisfying is computed only under `Full` and needs no I/O. Trust lookups are capped (50 packages, concurrency 4, each under `DEPS_DEV_CALL_TIMEOUT`, no extra hover timeout).

## 9. Rollout

`release.yml`: binary matrix list, strip, archives, sha256, cosign, upload, CycloneDX SBOM, release notes. `ci.yml`: `feature-matrix` and `feature-matrix-test` legs, `test-util` guard, adapter guard (`deps-mcp` tree must not contain `deps-lsp`; `deps-lsp` must not contain `deps-mcp`). Codecov component. CHANGELOG by the team lead, book and README by tech-writer.

## 10. Constitution Compliance

| Principle | Status | Notes |
|-----------|--------|-------|
| 1 One fix, one place | Compliant | shared `deps-cli`/`deps-core` seams |
| 2 Exhaustive `EcosystemId` | Compliant | schema and tests derive from `ALL` |
| 3 Non-blocking surface | Compliant | blocking reads in `spawn_blocking` |
| 4 No hand-rolled versions | Compliant | existing compiled matchers |
| 5 Verify live | Planned | live-tester |
| 6 Secrets | Compliant | no new secret types |
| 8 Breaking changes | Compliant | all public changes additive |

## 11. Risks and Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| `rmcp` macro API churn | medium | pin 3.13 minor line; expect Dependabot updates |
| `deps-cli` refactoring changes output | high | snapshots must not change |
| Large `check_manifest` result | low | documented 5000 cap |
| OSV in-flight type change breaks single-flight | medium | #1535/#1539 tests stay unchanged |

## 12. Contracts

| Item | Preconditions | Postconditions | Undefined behaviour |
|------|---------------|----------------|---------------------|
| `WorkspaceRoot::new(raw)` | none | Ok: canonical absolute existing directory, `ClaimBound::new` is `Some`; Err otherwise | none |
| `WorkspacePath::resolve(root, raw)` | none | Ok: canonical, under root, regular file, final component not a symlink, display path relative and sanitized. Empty, NUL or over 4096 bytes: `invalid_input`; lexical or symlink escape: `outside_workspace`; missing: `not_found`; final symlink: `symlink_refused`; other kinds: `not_a_file` | none (race documented) |
| `VirtualPath::parse(raw)` | none | Ok: `uri.path() == raw`, `cannot_be_a_base()`, `to_file_path()` is Err. `.github/workflows/ci.yml` routes to GitHub Actions, `a/b/Cargo.toml` to Cargo, `.gitlab-ci.yml` to GitLab CI; `x?y/package.json`, `a%2Fb`, `a\b`, `../x` are `invalid_input` | none |
| `walk::walk_from(roots, registry, gitignore, symlink, current_dir)` | none | equals `walk` for the same bound; `walk` unchanged | none |
| `config::check_config_lookup(paths, current_dir)` | none | equals the current `main.rs` lookup | none |
| `runtime::build_runtime_handles(policy, env, osv_endpoint)` | none | same handles as today; warnings carry today's texts in order; `deps-cli` stderr byte-identical | none |
| `RuntimeHandles::check_context(policy, exemptions)` | handles built from the same policy | the `CheckContext` `main.rs` builds today | handles from a different policy |
| `analyze::analyze_manifest_at(location, ..)` | as `analyze_manifest` | `File` equals `analyze_manifest`; `Unsaved` reads no path derived from the location | none |
| `report::inspect_manifest(location, display_path, content, ctx, depth)` | as `check_manifest` | `into_result()` equals `check_manifest`; dependencies in manifest order, capped; each finding attributed to at most one dependency, the rest unattributed. `Findings`: exactly today's requests. `Full`: same registry requests; at most 100 deps.dev requests, none if supply chain disabled or offline; `latest_satisfying` only for registry sources with a requirement and version data; `trust` only for a covered public source with a concrete in-use version | none |
| `lsp_helpers::latest_satisfying(formatter, requirement, versions, in_use)` | `versions.available` newest first | `Listed(v)`: admitted, not resolution-blocking yanked, not newer than `latest` unless pinned ahead or `latest` unlisted, and under `StableOnly` not a prerelease other than `latest` (both limits dropped when `requirement_floats_over_prereleases`); `NoneListed`: matcher compiled, none qualifies; `Unmodellable`: no matcher, oversized or unjudgeable requirement. No I/O. `resolve_latest` passes `in_use = None` | none |
| `update::run::check_gates(analysis, request)` | none | `Err(RegistryUnreachable)` iff `registry_unreachable` (checked first); else `Err(UnverifiedLatestCheck)` iff mode is Default and `has_unverified_latest_check`; else `GatedAnalysis` | none |
| `update::run::plan_checked(ecosystem, gated, content, ctx)` | enforced by `GatedAnalysis` (no other constructor) | plan equals today's `plan_with_target_probes`; applied items survive dedup and group/scope demotion; at most one replan; offline: no probe, zero unanswered. `CheckedPlan` exposes `plan`, `into_plan`, `unanswered_target_probes`, `applied_names`, `latest_osv_unchecked` | none |
| `format::json::update_item_document(item)` | none | equals the element `update_to_document` emits | none |
| `DepsDevClient::trust_target(..)` then `trust_signal(target, version)` | none | `None` (no request) when offline, uncovered or non-public; `DepsDevScope` stays the only target constructor | none |
| `OsvClient::advisory_record(id, timeout)` | `OsvId` validated | `Found`: id equals the query or an alias; 404: `NotFound`, not cached as found; failure, timeout or offline: `Unavailable`; cache entry older than 6 h is refetched; concurrent calls share one request | none |
| `Ecosystem::registry_lookup(name)` | name passed validation | default `(name, Registry)`; gitlab-ci and swift override; `None`: no request, `invalid_package_name` | none |
| `RequirementResolution::is_well_formed_requirement(req)`, `requirement_tag` | none | per-formatter shape check over `lsp_helpers/requirement_shape.rs`, default `true`; rejects non-requirements, does not prove a requirement parses; npm and Deno expose dist-tags | none |
| `EcosystemFormatter::validate_registry_package_name(name)` | none | Ok implies `validate_package_name` is Ok; default identical. Overrides reject: github-actions (and pre-commit) `./`, `.\`, `$/`, `docker://`; maven `${..}` and `@..@`; gradle unresolved names; nuget `$(..)`; swift anything but `owner/repo` or a non-GitHub registry URL; gitlab-ci a name without project and component | none |
| tool `check_manifest` | none | FR-005 to FR-009; `identity_lookups_incomplete` is the `ProbeReport::incomplete_identity_lookups` field (spec 088 FR-019), `ref_probes_unanswered` is `ProbeReport::unanswered()` | none |
| tool `resolve_latest` | compiled-in ecosystem | bad name: `invalid_package_name` with no request; miss: `package_not_found`; fetch failure: `registry_unavailable`; bad requirement: `invalid_input`; uses `registry_lookup`, `fetch_latest_versions_parallel`, then `latest_satisfying`, with `get_latest_matching` only when unmodellable or nothing matched; each pick is scanned through `name_only_scan_target` (one query when both are the same version), and anything short of an answer is `unchecked`, never `clean` | none |
| `deps_core::operator_routing::OperatorRouting::judge(ecosystem, project)` | called off the async workers; `project = None` reads no project file | never fails: what cannot be read or understood is `NotPublic(setting)`; no value, host or path leaves it, except that `OperatorRoute::Index` (only from a handle that opted into index queries, #2631; `deps-mcp` does not) holds the index URL behind a redacting `Debug` | none |
| `OperatorRoutes::{apply, take_notices}` | blocking | affected sources become `UnresolvedRepository`; a notice is recorded only when one changed; each setting is given once; the default judges nothing | none |
| `Ecosystem::name_only_scan_target(name, source, version)` | name passed validation | Ok: scan target under a confirmed OSV name, with the sibling tags of `version`; Err(`SkipReason`): non-public source, unmappable or unconfirmed name, or unknown siblings | none |
| `RequirementResolution::requirement_floats_over_prereleases(req)` | none | default `false`; NuGet `true` for floating prerelease forms; read only by `latest_satisfying` | none |
| tool `suggest_update` | none | FR-012, FR-013; no declaration requested: `not_declared`; security mode with the scan off: success with `unchecked` `offline` or `scan_disabled` | none |
| tool `explain_advisory` | none | invalid id: `invalid_input`; `advisory_not_found`; `advisory_unavailable` (also offline) | none |

Each `validate_registry_package_name` override ships with a unit test showing a shape that passes `validate_package_name` but is rejected by the override (so the base check alone would send it to the fetch path), or is dropped.

## 13. As shipped: further deviations

- New public API beyond the original plan: `PublishTime::to_rfc3339`, `fs_probe::read_to_string_capped_regular_no_follow` (a FIFO swapped in cannot block), `SkipReason::unscanned_class`, `egress_notice_guard(binary)`.
- The Cargo parser skips workspace discovery for opaque URIs (spec FR-018 exception).
- `Failure` implements rmcp `IntoCallToolResult`; a cancelled call returns a placeholder error.
- The `deps-cli` root workspace dependency has `default-features = false` so feature forwarding works.
- The default log filter is `warn`.

## See Also

- [[109-mcp-server/spec|spec]]
- [[109-mcp-server/tasks|tasks]]
- [[MOC-specs]]
