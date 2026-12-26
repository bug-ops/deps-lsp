# Key API Contracts

## No `async_trait`

All trait methods use `BoxFuture` instead of `#[async_trait]`:

```rust
// Correct
fn parse<'a>(
    &'a self,
    content: &'a str,
    uri: &'a url::Url,
) -> deps_core::ecosystem::BoxFuture<'a, Result<MyParseResult>> {
    Box::pin(async move { ... })
}

// Wrong — do not use
#[async_trait]
async fn parse(&self, content: &str, uri: &url::Url) -> Result<MyParseResult> { ... }
```

> **Note:** manifest/lock-file URIs are plain [`url::Url`](https://docs.rs/url), not
> `tower_lsp_server::ls_types::Uri` — `deps-lsp` converts an LSP `Uri` to a `url::Url` once at
> the document boundary, so every `EcosystemBase`/`TypedEcosystem`/`ParseResult`/`LockFileProvider` method below
> works with `url::Url` throughout.

## Position Tracking

Use `deps_core::lsp_helpers::LineOffsetTable` for byte offset to LSP position conversion:

```rust
use deps_core::lsp_helpers::LineOffsetTable;

let table = LineOffsetTable::new(content);
let position = table.byte_offset_to_position(content, byte_offset);
```

## `LockFileProvider` Signatures

```rust
impl LockFileProvider for MyLockParser {
    fn locate_lockfile(&self, manifest_uri: &url::Url) -> Option<PathBuf> { ... }
    fn locate_lockfile_with_gaps(&self, manifest_uri: &url::Url) -> LockfileLocation { ... } // optional; default wraps locate_lockfile with empty WalkGaps
    fn parse_lockfile<'a>(&'a self, lockfile_path: &'a Path)
        -> Pin<Box<dyn Future<Output = Result<ResolvedPackages>> + Send + 'a>> { ... }
}
```

Override `locate_lockfile_with_gaps` when directory traversal during lock-file discovery can fail
or truncate (`fs_probe::WalkGaps`), so callers do not mistake a partial walk for a missing lock
file.

## Dynamic Config Watches (`ParseResult::dynamic_watched_paths`)

When an ecosystem discovers governing files or directories only during parsing (instead of fixed
filenames in `EcosystemBase::watched_configs()`), implement `ParseResult::dynamic_watched_paths`:

```rust
fn dynamic_watched_paths(&self) -> Vec<deps_core::ecosystem::DynamicWatch> {
    vec![DynamicWatch::new(
        path,
        DynamicWatchScope::ExactFile, // or DynamicWatchScope::Subtree
        WatchedConfigEffect::ChangesRouting,
    )]
}
```

Prefer `ExactFile` and `Subtree` dynamic watches over blanket extension globs in `watched_configs()`.

## Redacted Errors (`DepsError`)

- `DepsError::InvalidUri(RedactedUrl)` carries a `RedactedUrl` directly (the former single-variant
  `InvalidUriTarget` enum was removed). Construct it via `DepsError::InvalidUri(raw.into())` or
  `RedactedUrl::from(...)` so credentials in malformed URIs cannot leak through `Display` or
  `Debug`.
- `DepsError::InvalidOwnerRepo(RedactedName)` handles invalid `owner/repo` identifiers
  (`InvalidUriTarget::OwnerRepo` was removed).
- `DepsError::UnsupportedEcosystem(UnsupportedSubject)` wraps `UnsupportedSubject` (`Id(RedactedName)`
  or `Document(RedactedUrl)`).
- `DepsError::ObjectStoreAccessDenied { url }` represents an S3 `AccessDenied` `403` body on an
  `HttpCache` GET path (distinct from `HttpStatus { status: 403 }`). Check HTTP status codes through
  `DepsError::http_status()` so both `403` variants are handled uniformly.

## Registry Client Method Naming and `fetch_versions`

At the `deps_core::Registry` trait boundary, **callers must use `Registry::fetch_versions(VersionQuery)`**
(or `Registry::fetch_version_catalog(VersionQuery)` when project-level `quarantine` / `deprecation`
signals apply). The former `get_versions_with`, `get_versions_from`, `get_versions_from_with_demand`,
and `get_versions_within` trait methods were consolidated into `fetch_versions(VersionQuery)`, and
`clippy.toml` (`disallowed-methods`) bans direct calls to `Registry::get_versions` outside the trait's
default forwarding body.

Each ecosystem crate's own registry struct (`{Ecosystem}Registry`) also exposes concrete, non-boxed
**inherent** methods alongside its `deps_core::Registry` trait impl — the trait method delegates to
its inherent counterpart (or uses `deps_core::impl_registry_versions_method!(fetch_versions)` when no
per-source routing, `PublishTimeDemand`, or deadline-bounded work applies). A new ecosystem crate must
use this exact vocabulary:

| Operation | Canonical name |
| --- | --- |
| Trait-level version fetch (with `VersionQuery`) | `fetch_versions` / `fetch_version_catalog` |
| Inherent (and base trait) fetch of all versions | `get_versions` (trait calls banned by `clippy.toml`) |
| Inherent fetch of all versions plus extra data (e.g. publish dates) | `get_versions_with` |
| Fetch the version matching a requirement | `get_latest_matching` |
| Search by query | `search` (inherent) / `search_raw` (trait) |
| Register an alternate/private registry source | `register_alternate` |
| Build the registry's web-display URL for a package | `package_url` (re-export from `lib.rs`) |
| Construct a client pointed at a non-default base URL | `with_base` |
| Pure in-memory getter (no I/O) | no `get_` prefix (Rust API Guidelines C-GETTER) |

**Sanctioned, named exceptions** (a deliberate #834 scope decision, not drift to fix):
- `gem_url` (`deps-bundler`), `crate_url` (`deps-cargo`), `jsr_package_url` (`deps-deno`) —
  ecosystem-specific display-URL builder names are fine to keep; only the *re-export*
  consistency (every `package_url`-named builder living in `lib.rs`) was in scope.
- The metadata-fetch **return type** stays per-ecosystem (`GemInfo`/`PackageInfo`/
  `ArtifactInfo`/`CrateInfo`/`DenoMetadata`/`GoMetadata`, ...) — only the *method* name
  converges on `get_package_metadata`; the six type names are unrelated data shapes with no
  shared field set, and unifying them is a separate, much larger design exercise this issue
  did not take on.

See `deps_core::Registry`'s own "Registry client API contract" doc section for the full
rationale, and `deps_core::registry_conformance!`'s `ty:` form to add a compile-time check
that your crate's registry struct exposes the first four names as true inherent methods
(not merely reachable through a trait — see `deps_core::conformance::NotInherent`'s doc).
Wired into 9 of the 15 ecosystem crates directly (`deps-maven`'s check transitively covers
`deps-gradle`, which reuses `deps-maven`'s `MavenCentralRegistry` unchanged); `deps-go`/
`deps-github-actions`/`deps-precommit` (no search endpoint to call at all — an inherent `search`
would be a fabricated stub existing only to pass this check) and `deps-deno`/`deps-gitlab-ci` (no
single struct the check's assumptions fit) are exempt, with the exact reasoning in
`deps_core::Registry`'s own doc.

## Requirement Recognition and Package Search

- `RequirementGate::recognise_requirement` returns a `RecognisedRequirement` or `None`; the render
  methods that take the declared requirement text accept only the former (see
  [Step 8](step-8-formatter.md#requirement-recognition)).
- `Registry::search` and `complete_package_names_generic` take a `&PublicQuery`, which only a
  `SearchGate` produces. `completions` receives the `&SearchGate`, so a name that routing keeps off
  the public registry is never searched there.

## Version Order and Formal Model

Version ordering and range matching of Maven, NuGet, Bundler, Composer, Go, Gradle, Dart, Swift and
PEP 440 are modelled in Lean 4 under `formal/`. A change to that behaviour must keep the model and
its differential tests in step, see
[Formal verification](https://github.com/bug-ops/deps-lsp/blob/main/CONTRIBUTING.md#formal-verification).

## Parse & Invalid-Declaration Budgets (`DependencyBudget` / `InvalidDeclarationBudget`)

Parsers bound retained dependencies with `DependencyBudget::new(MAX_DEPENDENCIES_PER_DOCUMENT)` and
invalid-declaration notices with a separate `InvalidDeclarationBudget` (`deps_core::dependency_cap`).
`DependencyBudget::allow()` was removed:

1. Gate expensive pre-parsing with `budget.reject_if_exhausted()`.
2. Only once a valid dependency is constructed, consume a slot with `budget.admit(dep)` — so invalid
   declarations never consume dependency slots.
3. Record invalid declarations through `InvalidDeclarationBudget::record_with` / `admit_with`.

## XML Element Text (`xml_text::ElementText`)

XML parsers (`deps-maven`, `deps-nuget`) accumulate element text across character/entity references
through `deps_core::xml_text::ElementText` (replacing the former mutable `FieldText::append`,
`append_reference`, and `is_poisoned` API):

```rust
let mut text = ElementText::open();
text.push_fragment(content, raw_slice, decoded_slice);
text.push_reference(ref_name, start, end);
let field = text.close(); // Option<Result<FieldText, UndecodableText>>
```

An undecodable reference yields `Err(UndecodableText { start, end })` rather than a partial or
corrupted string.

## Diagnostic Subjects (`Diagnostic::subject` / `DependencySubject`)

When multiple dependencies share a manifest range (e.g. a NuGet `Include="A;B"` list or a `go.work`
replacement anchored on a `require`), a range alone cannot distinguish which dependency produced a
diagnostic. `Diagnostic::subject()` returns `Option<&DependencySubject>`, and
`DependencySubject::matches(dep)` matches name, name range, version range, and requirement together.

## Target Probes (`TypedEcosystem::target_probes`)

When background verification depends on the exact update targets computed during planning (rather
than manifest-only pre-fetch probes), implement `TypedEcosystem::target_probes` (exposed via
`ParsedManifest::target_probes` and driven by `deps_engine::probe::run_target_probes`). Only
`deps-github-actions` overrides this today to verify that a candidate OSV fix tag still contains
the called workflow or action path.

## Workspace Coding & CI Rules

- **MSRV**: Rust `1.98`, Edition 2024 (`rust-version = "1.98"` in root `Cargo.toml`).
- **Assertions**: Use `std::assert_matches!` (`use std::assert_matches;`) instead of
  `assert!(matches!(..))` across tests, doc examples, and production code — enforced by CI.
- **Lint suppressions**: `clippy::allow_attributes` and `allow_attributes_without_reason` are denied
  workspace-wide (and enforced by CI grep). Always use `#[expect(lint, reason = "...")]` on the
  narrowest item instead of `#[allow(...)]`.
