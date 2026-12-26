# deps-core

[![Crates.io](https://img.shields.io/crates/v/deps-core)](https://crates.io/crates/deps-core)
[![docs.rs](https://img.shields.io/docsrs/deps-core)](https://docs.rs/deps-core)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-core)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

Core abstractions for deps-lsp: traits, caching, and generic LSP handlers.

This crate provides the shared infrastructure used by all ecosystem-specific crates in the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. Every ecosystem crate depends on `deps-core` and implements its `Ecosystem` trait.

## What this crate provides

- **`Ecosystem` trait** — Unified interface for all package ecosystems (parse, registry, format)
- **`EcosystemId` enum** — Exhaustive, typed identifier for every registered ecosystem, with `Display`/`FromStr` interop with `Ecosystem::id()`. Downstream code should match on this instead of the raw id string so a new ecosystem forces every relevant `match` to be updated at compile time
- **`PackageName`/`VersionReq` newtypes** — Distinguish a manifest package name from a version requirement string at the type level, threaded through `Registry`, `Ecosystem`, and `EcosystemFormatter` so the two cannot be swapped at a call site
- **`Registry` trait** — Abstraction over package registries with `fetch_versions(VersionQuery)` and `fetch_version_catalog(VersionQuery)` (`VersionCatalog`, `Quarantine`, `ReplacementName`)
- **`freshness` module** — Release-freshness signal (`PublishTime`, `FreshnessSettings`, `is_within_cooldown`) flagging a "latest" version still inside its cooldown window, mirroring GitHub Dependabot's default 3-day package cooldown
- **`edit` module** — `ManifestEdit`, `PlannedUpdate`, `UpdateKind`/`classify_update`, `UpdateScope`, `UpdateCandidate` (including `ReportOnly`), `collect_update_candidates`, `held_fallback_updates` (`HeldFallbackRequest`), and `plan_vulnerability_fix`: the edit planning shared by `deps-lsp`'s code actions/lenses and `deps-cli update`, including the cooldown-fallback guard (`lsp_helpers::fallback_edit_excludes_newer`) that decides whether a fallback edit is safe to write
- **`fs_probe` module** — Symlink-refusing atomic writes (`write_atomic`), bounded directory walks (`BoundedWalk`, `DirListing`, `WalkGaps`), and per-measurement I/O counters (`fs_probe::measure`, `test_util::block_on_probed`)
- **`config_trust` & `config_dedupe` modules** — Shared `ConfigTier`/`ScriptContext`/`OperatorPath`/`PathExecutable` trust-tier and `${VAR}`/`%VAR%` interpolation logic and config path deduplication
- **`dependency_cap` module** — Typed `DependencyBudget::admit`/`reject_if_exhausted` and separate `InvalidDeclarationBudget` so invalid entries never consume a valid dependency slot
- **`interval::VersionRange`, `lsp_helpers::BoundedVersionReq` and `MatchedSpans`** — shared bounded-interval requirement matching and oversized-requirement gating, so every ecosystem rejects unsatisfiable or pathological ranges the same way
- **`policy_config::{GossipConfig, TyposquatConfig}`** — opt-in deps.dev GOSSIP-signal and typosquat-similarity settings (both default off), plus shared `MAX_COOLDOWN` / `FETCH_TIMEOUT_CEILING` constants
- **Advisory exemptions** — operator-controlled exemption entries replace a matching advisory with an `advisory-exempted` notice (`DiagnosticKind::AdvisoryExempted`); confirmed malware is never exemptible
- **`library_docs` and `packagist` modules** — version-exact library documentation (types, structured-source parsers and the sanitising text pipeline) and Packagist minified-metadata expansion, shared by the Composer client and `library_docs`
- **`search_gate` module** — `SearchGate` decides whether typed text may reach a public package search; only its `PublicQuery` is accepted by `Registry::search`
- **`LockFileProvider` trait** — Abstract lock file parsing for resolved versions, including `locate_lockfile_with_gaps` (`LockfileLocation`) and `load_resolved_versions_with_gaps` (`LockfileOutcome`)
- **Generic LSP handlers** — `generate_inlay_hints`, `generate_hover`, `generate_code_actions`, `generate_diagnostics_from_cache`, `collect_update_all_edits` (scoped by `UpdateScope`), and `update_all_lens`, taking a bundled `VersionData` (cached + resolved version maps) to avoid swapping same-typed arguments at call sites
- **`collect_update_all_edits`** — batch `TextEdit`s bringing every safely-editable outdated dependency to latest, shared across all ecosystems; guards against rewriting a `version_range` that isn't actually the version literal (`IndirectVersion`, `NameSpan`, property references, DSL variables, catalog aliases, synthesized range bounds)
- **`HttpCache`** — ETag/Last-Modified caching for registry HTTP requests, with a streaming 32 MiB default response-size cap and an opt-in disk tier (`set_persistence`, `flush_persistence`; memory-only unless a caller enables it)
- **`osv::OsvClient`** — batches dependency versions against the [OSV.dev](https://osv.dev) vulnerability database (`POST /v1/querybatch`), resolves matching advisories (bounded record-fetch concurrency, in-flight dedup, GitHub Actions advisories matched locally by canonical name), and caches both queries and records independently of `HttpCache` (OSV sends no cache validators). `EcosystemId::osv_ecosystem()` and `EcosystemFormatter::osv_package_name()` provide the per-ecosystem mapping
- **`check_toml_nesting_depth`** — single-pass structural guard rejecting pathologically nested TOML (bracket depth and dotted-key/header segment count) before it reaches the recursive-descent `toml_span` parser
- **`parse_toml_checked`** — the single shared entry point combining `check_toml_nesting_depth` with `toml_span::parse`, returning a `CheckedTomlError` (`NestingTooDeep`/`Syntax`) callers can branch on; `NestingTooDeep` carries a `TomlDepthGuard` saying whether the pre-scan or `toml-span`'s native depth limit rejected the input
- **`check_yaml_nesting_depth`** — single-pass structural guard rejecting pathologically nested YAML (flow bracket depth and block-style indentation/dash-chain nesting) before it reaches the recursive-descent `yaml-rust2` parser
- **`check_yaml_expansion`** — streaming pre-pass over `yaml-rust2`'s own parser event stream rejecting YAML whose anchor/alias references would expand to an excessive number of allocated bytes (billion-laughs-style), independent of nesting depth
- **`lockfile::read_lockfile_content`** — shared read-and-error-wrap helper for lock file parsers
- **`deps_dev::DepsDevClient`** — deps.dev client for typosquat-similarity and GOSSIP cooldown/low-usage findings, plus the supply-chain trust signal, resolving a dependency's linked source repository, OpenSSF Scorecard score, and SLSA/attestation provenance status (`SupplyChainTrustSignal`, `ScorecardSummary`, `ProvenanceStatus`)
- **`licenses::LicensePolicy`** — SPDX allow/deny-list evaluation shared by every ecosystem's `license_policy` diagnostic, plus `Ecosystem::fetch_license`/`license_source()` sealed-trait hooks for tier-3 ecosystems whose license isn't already present in the hot-path registry response
- **`xml_text::ElementText` / `xml_bounds`** — Streaming XML bounds and character/entity decoding shared by Maven and NuGet
- **`diagnostic::Diagnostic`/`RelatedInformation`** — Sanitize and cap their message/code text at construction (control characters, bidi/invisible-character overrides, unbounded length), attach typed `DependencySubject` metadata (`with_subject`) and notes (`with_note`), and expose diagnostic codes (`QUARANTINED_DIAGNOSTIC_CODE`, `UNLOCKED_ACTION_DIAGNOSTIC_CODE`, `MOVED_LOCKED_TAG_DIAGNOSTIC_CODE`)
- **`redact::url_for_tracing`/`RedactedUrl`** — masks credentials and token-shaped host/path segments (GitLab job tokens, base64url and marker-gated hex tokens) in tracing output; `PackageName::for_tracing()` sweeps control characters (CWE-117)
- **`redact::redact_parse_error_for_log`** — redacts credential-shaped substrings from a parser error before it reaches logs or an LSP-visible diagnostic
- **`rate_limit::RateLimitGate`** — process-lifetime cooldown gate shared by ecosystem registry clients to stop hammering an upstream once it has rate-limited or auth-rejected a request
- **Error types** — Unified error handling with `thiserror`, typed `UnsupportedSubject` / `RedactedUrl` / `InvalidOwnerRepo` payloads, and `ObjectStoreAccessDenied` (403 S3 miss)

## Installation

```toml
[dependencies]
deps-core = "9.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Implementing a new ecosystem

```rust
use deps_core::{EcosystemBase, Registry, TypedEcosystem};

pub struct MyEcosystem {
    registry: Arc<MyRegistry>,
    formatter: MyFormatter,
}

impl EcosystemBase for MyEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId { deps_core::EcosystemId::Cargo }
    fn display_name(&self) -> &'static str { "My Ecosystem" }
    fn manifest_filenames(&self) -> &[&'static str] { &["my-manifest.json"] }
    fn registry(&self) -> Arc<dyn Registry> { self.registry.clone() }
    // ... completion_insert_text and the other required methods
}

impl TypedEcosystem for MyEcosystem {
    type Parsed = MyParseResult;
    type Formatter = MyFormatter; // MyFormatter::Dep must be MyParseResult's dependency type

    fn own_formatter(&self) -> &MyFormatter { &self.formatter }

    fn parse<'a>(&'a self, content: &'a str, uri: &'a Url)
        -> BoxFuture<'a, Result<MyParseResult>>
    {
        // Parse the manifest and return dependencies with source positions
        todo!()
    }
}
```

## Versioning

`deps-core`'s public trait signatures (`EcosystemBase`, `TypedEcosystem`, `Dependency`, `ParseResult`,
`EcosystemFormatter`) — and its public `lsp_helpers` / `completion` helper functions —
are typed directly against `tower_lsp_server::ls_types` types. `tower-lsp-server` is pinned
pre-1.0, so a `tower-lsp-server` minor bump (e.g. 0.23 → 0.24) is not an implementation
detail `deps-core` can absorb silently — it forces a breaking release of `deps-core`, which
takes a major version bump like any other breaking change to a published crate's public API.

If you implement `EcosystemBase`/`TypedEcosystem` outside this workspace, depend on the exact matching
`tower-lsp-server` version via `deps_core::tower_lsp_server` rather than adding your own
separate direct dependency on `tower-lsp-server`, to avoid it drifting out of sync with the
version `deps-core` was built against.

## License

[MIT](../../LICENSE)
