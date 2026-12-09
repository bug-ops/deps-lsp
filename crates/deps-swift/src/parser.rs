//! Package.swift parser using regex-based approach.
//!
//! Parses .package() declarations using regular expressions after stripping
//! comments to avoid false positives. Byte offsets are preserved during
//! comment stripping for accurate LSP position tracking.

use crate::config::{ResolvedSwiftRegistry, SwiftParseContext, SwiftRegistriesConfig};
use crate::package_location::{PackageLocation, RegistryIdentity, RegistryIdentityBuf};
use crate::scm::{
    RegistryIndexUrl, ScmLookupUrl, ScmSwizzleMode, SwiftForm, SwiftOrigin, SwiftRequirementForm,
    decide_from_memo,
};
use crate::types::SwiftDependency;
use deps_core::lsp_helpers::{LineOffsetTable, byte_span_to_range};
use deps_core::parser::DependencySource;
use deps_core::position::Range;
use regex::Regex;
use std::sync::LazyLock;
use std::time::Instant;
use url::Url;

/// Result of parsing a Package.swift file.
#[non_exhaustive]
#[derive(Debug)]
pub struct SwiftParseResult {
    /// Dependencies found in the `Package.swift` manifest.
    pub dependencies: Vec<SwiftDependency>,
    /// URI of the manifest this result was parsed from.
    pub uri: Url,
    /// `Some((kept, total))` once the manifest declared more dependencies than
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT` (#796), read by
    /// [`deps_core::ParseResult::dependency_truncation`]'s override below.
    pub dependency_truncation: Option<deps_core::DependencyTruncation>,
    /// SE-0292 registries the manifest's `id:` dependencies resolved to (deduplicated), for
    /// [`crate::SwiftRegistry::register_alternate`].
    pub resolved_registries: Vec<ResolvedSwiftRegistry>,
    /// `id:` dependencies whose registry URL is blocked by the workspace-registry policy.
    pub blocked_registries: Vec<deps_core::BlockedRegistryOccurrence>,
    /// `id:` dependencies whose registry entry was rejected for another reason.
    pub rejected_registries: Vec<deps_core::RejectedRegistryOccurrence>,
    /// `id:` dependencies whose identity is not `scope.name` (#2181), read by
    /// [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
}

deps_core::impl_parse_result!(
    SwiftParseResult,
    SwiftDependency {
        dependencies: dependencies,
        uri: uri,
        dependency_truncation: dependency_truncation,
        blocked_registries: blocked_registries,
        rejected_registries: rejected_registries,
        invalid_declarations: invalid_declarations,
    }
);

/// Optional legacy `name:` label preceding the `url:`/`path:` argument.
const LEGACY_LABEL: &str = r#"(?:name\s*:\s*"[^"]*"\s*,\s*)?"#;

/// Closes a `.package(...)` call, tolerating a trailing comma after the last argument (#1673).
const CALL_END: &str = r"\s*,?\s*\)";

/// Ends a `.package(...)` match at the `traits:` label or the closing parenthesis.
///
/// `traits:` is the last argument of every SwiftPM `.package` overload, so its value is never
/// scanned: any nesting depth, a variable, or an unclosed `[` cannot swallow later entries (#1688).
const ARGS_END: &str = r"(?:\s*,\s*traits\s*:|\s*,?\s*\))";

/// Compiles a `.package(url: "<capture 1>", <requirement>)` pattern.
///
/// Used by the forms that only exist for Git URLs (`branch`, `revision`); `requirement` is the
/// pattern between the URL and [`ARGS_END`].
// Compile-time-constant patterns; a malformed literal is a build-visible programmer error,
// not attacker-influenceable input.
#[expect(clippy::expect_used, reason = "constant regex literal")]
fn url_package_regex(requirement: &str) -> Regex {
    Regex::new(&format!(
        r#"(?s)\.package\s*\(\s*{LEGACY_LABEL}url\s*:\s*"([^"]+)"\s*,\s*{requirement}{ARGS_END}"#
    ))
    .expect("url package regex")
}

/// Compiles a `.package(url: "<url>" | id: "<id>", <requirement>)` pattern for the forms valid
/// with a registry requirement; the head is captured as named group `url` or `id`.
#[expect(clippy::expect_used, reason = "constant regex literal")]
fn registry_package_regex(requirement: &str) -> Regex {
    Regex::new(&format!(
        r#"(?s)\.package\s*\(\s*(?:{LEGACY_LABEL}url\s*:\s*"(?P<url>[^"]+)"|id\s*:\s*"(?P<id>[^"]+)")\s*,\s*{requirement}{ARGS_END}"#
    ))
    .expect("registry package regex")
}

// `from: "x"`.
static RE_FROM: LazyLock<Regex> =
    LazyLock::new(|| registry_package_regex(r#"from\s*:\s*"(?P<ver>[^"]+)""#));

static RE_UP_TO_NEXT_MAJOR: LazyLock<Regex> = LazyLock::new(|| {
    registry_package_regex(&format!(
        r#"\.upToNextMajor\s*\(\s*from\s*:\s*"(?P<ver>[^"]+)"{CALL_END}"#
    ))
});

static RE_UP_TO_NEXT_MINOR: LazyLock<Regex> = LazyLock::new(|| {
    registry_package_regex(&format!(
        r#"\.upToNextMinor\s*\(\s*from\s*:\s*"(?P<ver>[^"]+)"{CALL_END}"#
    ))
});

static RE_EXACT: LazyLock<Regex> = LazyLock::new(|| {
    registry_package_regex(&format!(r#"\.exact\s*\(\s*"(?P<ver>[^"]+)"{CALL_END}"#))
});

// `exact: "x"`.
static RE_EXACT_LABELLED: LazyLock<Regex> =
    LazyLock::new(|| registry_package_regex(r#"exact\s*:\s*"(?P<ver>[^"]+)""#));

static RE_RANGE_HALF_OPEN: LazyLock<Regex> =
    LazyLock::new(|| registry_package_regex(r#""(?P<lower>[^"]+)"\s*\.\.<\s*"(?P<upper>[^"]+)""#));

static RE_RANGE_CLOSED: LazyLock<Regex> =
    LazyLock::new(|| registry_package_regex(r#""(?P<lower>[^"]+)"\s*\.\.\.\s*"(?P<upper>[^"]+)""#));

static RE_URL_BRANCH: LazyLock<Regex> =
    LazyLock::new(|| url_package_regex(&format!(r#"\.branch\s*\(\s*"([^"]+)"{CALL_END}"#)));

// `branch: "x"`.
static RE_URL_BRANCH_LABELLED: LazyLock<Regex> =
    LazyLock::new(|| url_package_regex(r#"branch\s*:\s*"([^"]+)""#));

static RE_URL_REVISION: LazyLock<Regex> =
    LazyLock::new(|| url_package_regex(&format!(r#"\.revision\s*\(\s*"([^"]+)"{CALL_END}"#)));

// `revision: "sha"`.
static RE_URL_REVISION_LABELLED: LazyLock<Regex> =
    LazyLock::new(|| url_package_regex(r#"revision\s*:\s*"([^"]+)""#));

// Same guarantee as `url_package_regex` above.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?s)\.package\s*\(\s*{LEGACY_LABEL}path\s*:\s*"([^"]+)"{ARGS_END}"#
    ))
    .expect("RE_PATH")
});

/// Converts a `github.com` Git URL to an `owner/repo` identity string.
///
/// Accepts HTTPS/SSH URL forms (`https://github.com/owner/repo`, `git@github.com:owner/repo`)
/// and strips a trailing `.git` suffix (before or after a trailing slash). Returns `None` for
/// any URL whose host is not GitHub's (a self-hosted git server, GitLab, or any other host —
/// #979: this crate's registry backend only resolves GitHub `owner/repo` identities via the
/// GitHub API, so silently mapping a non-GitHub URL onto an `owner/repo` pair would query an
/// unrelated, attacker-nameable GitHub repository with the user's `GITHUB_TOKEN` attached).
pub fn url_to_identity(url: &str) -> Option<String> {
    let parsed = parse_git_url(url)?;
    let host = parsed.host_str()?;
    if !deps_core::github::is_github_host(host) {
        return None;
    }

    let trimmed = parsed.path().trim_end_matches('/');
    let path = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if let [owner, repo] = parts.as_slice() {
        Some(format!("{owner}/{repo}"))
    } else {
        None
    }
}

/// Normalizes an SSH-style Git URL (`git@host:owner/repo[.git]`) to an `https://` URL and
/// parses it, so every caller that needs a dependency URL's host handles both URL shapes
/// the same way.
///
/// Shared by [`url_to_identity`] above and `formatter::is_non_github_registry_url` (#983
/// critic S2): both need "what host does this dependency URL point at," and deriving that
/// twice — once here, once in the formatter — let the formatter's copy silently miss the
/// SSH shape (`Url::parse` fails outright on a raw `git@host:path` string with no scheme).
/// Sharing this step means the two call sites can no longer drift on which URL shapes they
/// recognize.
pub(crate) fn parse_git_url(url: &str) -> Option<reqwest::Url> {
    // Normalize SSH-style URLs (git@host:owner/repo[.git]) to an https URL so the rest of
    // this function only ever deals with one shape.
    let normalized = if let Some(rest) = url.strip_prefix("git@") {
        let (host, path) = rest.split_once(':')?;
        format!("https://{host}/{path}")
    } else {
        url.to_string()
    };

    // `reqwest::Url` re-exports `url::Url` — reuse it rather than adding a second URL-parsing
    // dependency (`deps-swift` already depends on `reqwest`, and `formatter::osv_package_name`
    // parses the same way).
    reqwest::Url::parse(&normalized).ok()
}

/// Resolves the display name and [`DependencySource`] for a registry-form (`from:`,
/// `.upToNextMajor`, `.upToNextMinor`, `.exact`, `..<`, `...`) dependency URL.
///
/// A GitHub URL resolves to [`DependencySource::Registry`] under its `owner/repo` identity,
/// enabling GitHub-tags version resolution. Any other host (#979) still keeps the dependency
/// visible — matching the `.branch`/`.revision` forms below — as [`DependencySource::Git`]
/// with the raw URL as its name, so it renders in hover/document-link/inlay-hint output
/// instead of silently vanishing, while never being queried against GitHub
/// (`EcosystemFormatter::can_resolve_source` defaults to `Registry`-only, which this crate
/// does not override).
///
/// An `id:` dependency (SE-0292) resolves through `resolver`: to an `AlternateRegistry` when its
/// scope maps to a valid registry, otherwise to a `CustomRegistry` that is shown but never queried.
///
/// A `url:` dependency the SCM-to-registry setting swaps (spec 088) resolves exactly like an
/// `id:` dependency served by the user-tier registry and carries [`SwiftOrigin::Swizzled`].
fn resolve_registry_source(
    location: PackageLocation<'_>,
    name_range: Range,
    resolver: &mut IdResolver<'_>,
) -> (String, DependencySource, SwiftOrigin) {
    match location {
        PackageLocation::Url(url_str) => {
            if let Some((identity, index, scm)) = resolver.swizzle(ScmLookupUrl::parse(url_str)) {
                return (
                    identity.to_string(),
                    DependencySource::AlternateRegistry {
                        index: index.as_str().to_string(),
                        mirrors_public_registry: false,
                    },
                    SwiftOrigin::Swizzled {
                        scm,
                        identity,
                        index,
                    },
                );
            }
            match url_to_identity(url_str) {
                Some(identity) => (identity, DependencySource::Registry, SwiftOrigin::Declared),
                None => (
                    url_str.to_string(),
                    DependencySource::Git {
                        url: url_str.to_string(),
                        rev: None,
                    },
                    SwiftOrigin::Declared,
                ),
            }
        }
        PackageLocation::Id(id) => (
            id.to_string(),
            resolver.resolve(&id, name_range),
            SwiftOrigin::Declared,
        ),
    }
}

impl SwiftDependency {
    /// Puts a swizzled dependency back on its source-control form, as if it had never been
    /// swapped. A declared dependency is left alone.
    pub(crate) fn revert_to_scm(&mut self) {
        if self.origin == SwiftOrigin::Declared {
            return;
        }
        // Only a `url:` declaration can have been swizzled.
        let Some(url) = &self.url else { return };
        match url_to_identity(url.expose_secret()) {
            Some(identity) => {
                self.name = identity.into();
                self.source = DependencySource::Registry;
            }
            None => {
                self.name = url.expose_secret().into();
                self.source = DependencySource::Git {
                    url: url.expose_secret().to_string(),
                    rev: None,
                };
            }
        }
        self.origin = SwiftOrigin::Declared;
    }
}

/// Resolves `id:` dependencies against `registries.json`, reading the tiers lazily on the first
/// one so a manifest without `id:` dependencies does no file I/O.
struct IdResolver<'c> {
    context: Option<(&'c SwiftParseContext, &'c Url)>,
    config: std::cell::OnceCell<SwiftRegistriesConfig>,
    /// The user tier alone, read on the first swizzle candidate (never the project tier).
    user_config: std::cell::OnceCell<SwiftRegistriesConfig>,
    used: Vec<ResolvedSwiftRegistry>,
    blocked: Vec<deps_core::BlockedRegistryOccurrence>,
    rejected: Vec<deps_core::RejectedRegistryOccurrence>,
}

impl<'c> IdResolver<'c> {
    /// A resolver with no registry configuration: every `id:` stays an unresolved `CustomRegistry`.
    const fn unconfigured() -> Self {
        Self {
            context: None,
            config: std::cell::OnceCell::new(),
            user_config: std::cell::OnceCell::new(),
            used: Vec::new(),
            blocked: Vec::new(),
            rejected: Vec::new(),
        }
    }

    const fn configured(context: &'c SwiftParseContext, uri: &'c Url) -> Self {
        Self {
            context: Some((context, uri)),
            config: std::cell::OnceCell::new(),
            user_config: std::cell::OnceCell::new(),
            used: Vec::new(),
            blocked: Vec::new(),
            rejected: Vec::new(),
        }
    }

    /// The registry identity `scm` is swapped to, when the SCM-to-registry setting is on, the
    /// trusted user-tier default registry maps the repository to one identity and the user tier
    /// routes its scope. Reads only the memo; never touches the network.
    ///
    /// The registry the identity resolves through is recorded in `used`, so it is registered
    /// like the registry of an `id:` dependency.
    fn swizzle(
        &mut self,
        scm: Option<ScmLookupUrl>,
    ) -> Option<(RegistryIdentityBuf, RegistryIndexUrl, ScmLookupUrl)> {
        let (context, _) = self.context?;
        let mode = context.scm_mode();
        match mode {
            ScmSwizzleMode::Replace => {}
            ScmSwizzleMode::Disabled => return None,
        }
        let scm = scm?;
        let config = self.user_config.get_or_init(|| context.resolve_user_tier());
        let lookup = config.trusted_lookup();
        if lookup.is_none() {
            context.scm_handle().warn_missing_default_once();
        }
        let form = decide_from_memo(
            mode,
            lookup.as_ref(),
            SwiftRequirementForm::Version,
            Some(&scm),
            context.identity_memo().map(std::sync::Arc::as_ref),
            Instant::now(),
        );
        match form {
            SwiftForm::Scm => None,
            SwiftForm::RegistryIdentity { identity, index } => {
                let routed =
                    lookup.and_then(|lookup| lookup.route(&identity.as_identity().scope_key()));
                if let Some(resolved) = routed
                    && !self.used.iter().any(|used| used.url == resolved.url)
                {
                    self.used.push(resolved.clone());
                }
                Some((identity, index, scm))
            }
        }
    }

    fn resolve(&mut self, id: &RegistryIdentity<'_>, name_range: Range) -> DependencySource {
        let scope = id.scope_key();
        let Some((context, uri)) = self.context else {
            return DependencySource::CustomRegistry {
                url: scope.to_string(),
            };
        };
        let config = self.config.get_or_init(|| context.resolve(uri));
        if let Some(blocked) = config.blocked_class_for(&scope) {
            self.blocked.push(blocked.into_occurrence(name_range));
        } else if let Some(rejected) = config.rejected_reason_for(&scope) {
            self.rejected.push(rejected.into_occurrence(name_range));
        }
        if let Some(resolved) = config.resolved_registry_for(&scope)
            && !self.used.iter().any(|used| used.url == resolved.url)
        {
            self.used.push(resolved.clone());
        }
        config.resolve_source_for(&scope)
    }
}

/// Extracts the `url`/`id` head capture of a registry-form match; `None` for an invalid `id:`.
fn locate<'c>(
    cap: &regex::Captures<'_>,
    content: &'c str,
) -> Option<(std::ops::Range<usize>, PackageLocation<'c>)> {
    if let Some(url) = cap.name("url") {
        return Some((url.range(), PackageLocation::Url(content.get(url.range())?)));
    }
    let id = cap.name("id")?;
    let id_str = content.get(id.range())?;
    let Some(identity) = RegistryIdentity::parse(id_str) else {
        tracing::debug!(len = id_str.len(), "skipping invalid registry id");
        return None;
    };
    Some((id.range(), PackageLocation::Id(identity)))
}

/// Strips comments from Package.swift content, replacing comment characters
/// with spaces to preserve byte offsets for accurate position tracking.
///
/// Handles:
/// - `//` line comments (not inside string literals)
/// - `/* ... */` block comments (not nested)
///
/// Thin wrapper over the shared [`deps_core::quote_scan::blank_comments`] (#1022) — kept
/// as its own named function so its callers and the offset-preservation contract below
/// stay stable regardless of where the scan itself lives.
fn strip_comments(content: &str) -> String {
    blank_raw_delimiters(deps_core::quote_scan::blank_comments(
        content,
        deps_core::quote_scan::ScanSyntax::Swift,
    ))
}

/// A raw string literal without quotes or backslashes, which therefore reads like a plain one.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_RAW_STRING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?P<open>#+)"[^"\\\n]*"(?P<close>#+)"#).expect("RE_RAW_STRING"));

/// Blanks the `#` delimiters of such literals (`#"..."#`), preserving byte offsets.
fn blank_raw_delimiters(mut content: String) -> String {
    let spans: Vec<_> = RE_RAW_STRING
        .captures_iter(&content)
        .filter_map(|cap| Some((cap.name("open")?.range(), cap.name("close")?.range())))
        .filter(|(open, close)| open.len() == close.len())
        .flat_map(<[_; 2]>::from)
        .collect();
    for span in spans {
        let spaces = " ".repeat(span.len());
        content.replace_range(span, &spaces);
    }
    content
}

/// Exclusive upper-bound major for `upToNextMajor`/`from:` requirements.
///
/// `None` when the major is not numeric or `+ 1` would overflow `u64`; callers then declare no
/// upper bound instead of panicking (debug) or wrapping to an inverted range (release).
fn next_major(version: &str) -> Option<u64> {
    version
        .split('.')
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_add(1)
}

/// Exclusive upper bound `major.(minor + 1).0` for `upToNextMinor`; `None` as for [`next_major`].
fn next_minor(major: &str, minor: &str) -> Option<String> {
    let major_num = major.parse::<u64>().ok()?;
    let minor_num = minor.parse::<u64>().ok()?.checked_add(1)?;
    Some(format!("{major_num}.{minor_num}.0"))
}

/// `>=lower` plus an `, <upper` clause when the upper bound is representable.
fn bounded_req(lower: &str, upper: Option<String>) -> String {
    upper.map_or_else(
        || format!(">={lower}"),
        |upper| format!(">={lower}, <{upper}"),
    )
}

/// Parses a Package.swift file and returns all dependencies with LSP positions.
///
/// Uses regex matching after stripping comments. Byte offsets are preserved
/// throughout so LSP positions are computed correctly. Without a registry configuration, every
/// `id:` dependency stays an unresolved `CustomRegistry`; see
/// [`parse_package_swift_with_context`].
///
/// # Examples
///
/// ```
/// use deps_swift::parse_package_swift;
///
/// let uri = url::Url::parse("file:///proj/Package.swift").unwrap();
/// let manifest = r#".package(url: "https://github.com/apple/swift-nio", from: "2.0.0")"#;
/// assert_eq!(parse_package_swift(manifest, &uri).dependencies.len(), 1);
/// ```
#[must_use]
pub fn parse_package_swift(content: &str, uri: &Url) -> SwiftParseResult {
    parse_with_resolver(content, uri, IdResolver::unconfigured())
}

/// Like [`parse_package_swift`], but resolves `id:` dependencies against the project and user
/// `registries.json` tiers described by `context`.
///
/// # Examples
///
/// ```
/// use deps_swift::{SwiftParseContext, parse_package_swift_with_context};
///
/// // No `registries.json` applies to a URI without a file path, so the `id:` stays unresolved.
/// let uri = url::Url::parse("untitled:Package.swift").unwrap();
/// let manifest = r#".package(id: "Acme.Net", from: "1.0.0")"#;
/// let parsed = parse_package_swift_with_context(manifest, &uri, &SwiftParseContext::default());
/// assert_eq!(parsed.dependencies.len(), 1);
/// assert!(parsed.resolved_registries.is_empty());
/// ```
#[must_use]
pub fn parse_package_swift_with_context(
    content: &str,
    uri: &Url,
    context: &SwiftParseContext,
) -> SwiftParseResult {
    parse_with_resolver(content, uri, IdResolver::configured(context, uri))
}

/// A mandatory capture group: its byte span and its text.
struct RequiredGroup<'a> {
    span: std::ops::Range<usize>,
    text: &'a str,
}

// Capture-group slices use regex match offsets, always char boundaries; offsets taken on
// `stripped` are valid in `content` too because `strip_comments` overwrites byte-for-byte
// (length- and boundary-preserving). Group 0 always exists on a successful match; the
// `ver`/`lower`/`upper` and numbered groups are mandatory (never `?`-optional), so their
// `unwrap()` is always `Some`. The alternative `url`/`id` head is optional per group and goes
// through `locate` instead.
#[expect(
    clippy::unwrap_used,
    reason = "the regex groups read here are mandatory, so always `Some`"
)]
fn required<'a>(group: Option<regex::Match<'_>>, content: &'a str) -> RequiredGroup<'a> {
    let range = group.unwrap().range();
    RequiredGroup {
        #[expect(
            clippy::string_slice,
            reason = "regex match offsets are char boundaries"
        )]
        text: &content[range.clone()],
        span: range,
    }
}

/// The requirement a registry-form match declares, and the literal an edit would rewrite.
struct VersionedPin {
    version_req: String,
    span: std::ops::Range<usize>,
    literal: Option<String>,
}

impl VersionedPin {
    /// A single-literal form: the literal is the whole requirement text.
    fn single(version: &RequiredGroup<'_>, version_req: String) -> Self {
        Self {
            version_req,
            span: version.span.clone(),
            literal: Some(version.text.to_string()),
        }
    }

    /// A two-literal range form, whose `span` covers only the lower bound.
    ///
    /// The literal is deliberately `None`, unlike every other registry form: reporting the
    /// lower bound as the literal would let the guard pass and the edit rewrite it alone,
    /// inverting the range (e.g. `"1.0.0"..<"2.0.0"` -> `"3.5.0"..<"2.0.0"`) — SwiftPM traps on
    /// `lowerBound > upperBound`, corrupting the whole manifest (#367 C1). `None` keeps this form
    /// fail-closed.
    fn range(lower: &RequiredGroup<'_>, version_req: String) -> Self {
        Self {
            version_req,
            span: lower.span.clone(),
            literal: None,
        }
    }
}

type PinForm = fn(&regex::Captures<'_>, &str) -> VersionedPin;

fn up_to_next_major_pin(cap: &regex::Captures<'_>, content: &str) -> VersionedPin {
    let ver = required(cap.name("ver"), content);
    let version_req = bounded_req(ver.text, next_major(ver.text).map(|n| format!("{n}.0.0")));
    VersionedPin::single(&ver, version_req)
}

fn up_to_next_minor_pin(cap: &regex::Captures<'_>, content: &str) -> VersionedPin {
    let ver = required(cap.name("ver"), content);
    let mut parts = ver.text.split('.');
    let major = parts.next().unwrap_or("0");
    let minor = parts.next().unwrap_or("0");
    let version_req = bounded_req(ver.text, next_minor(major, minor));
    VersionedPin::single(&ver, version_req)
}

fn exact_pin(cap: &regex::Captures<'_>, content: &str) -> VersionedPin {
    let ver = required(cap.name("ver"), content);
    let version_req = format!("={}", ver.text);
    VersionedPin::single(&ver, version_req)
}

fn half_open_range_pin(cap: &regex::Captures<'_>, content: &str) -> VersionedPin {
    let lower = required(cap.name("lower"), content);
    let upper = required(cap.name("upper"), content);
    let version_req = format!(">={}, <{}", lower.text, upper.text);
    VersionedPin::range(&lower, version_req)
}

fn closed_range_pin(cap: &regex::Captures<'_>, content: &str) -> VersionedPin {
    let lower = required(cap.name("lower"), content);
    let upper = required(cap.name("upper"), content);
    let version_req = format!(">={}, <={}", lower.text, upper.text);
    VersionedPin::range(&lower, version_req)
}

fn from_pin(cap: &regex::Captures<'_>, content: &str) -> VersionedPin {
    let ver = required(cap.name("ver"), content);
    let version_req = bounded_req(ver.text, next_major(ver.text).map(|n| format!("{n}.0.0")));
    VersionedPin::single(&ver, version_req)
}

/// What the scan passes share: the manifest text, spans already claimed by an earlier pass, the
/// per-document dependency budget (#796, shared across all 9 passes, not per form) and the
/// dependencies found so far.
struct ScanState<'a> {
    content: &'a str,
    line_table: LineOffsetTable,
    matched: deps_core::MatchedSpans,
    budget: deps_core::DependencyBudget,
    resolver: IdResolver<'a>,
    dependencies: Vec<SwiftDependency>,
    invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
    /// Separate from `budget`, so a notice never displaces a dependency.
    invalid_budget: deps_core::InvalidDeclarationBudget,
}

impl ScanState<'_> {
    /// Captures `content`/`line_table` so passes only hand over byte spans.
    fn range(&self, span: &std::ops::Range<usize>) -> Range {
        byte_span_to_range(self.content, &self.line_table, span.start, span.end)
    }

    /// Whether the budget still has room; an over-cap match is still claimed so no later pass
    /// re-reads it. The slot is charged only by [`Self::push`].
    fn has_room(&mut self, full: &std::ops::Range<usize>) -> bool {
        let exhausted = self.budget.reject_if_exhausted();
        if exhausted {
            self.matched.insert(full.clone());
        }
        !exhausted
    }

    fn report_invalid_id(&mut self, cap: &regex::Captures<'_>) {
        let Some(id) = cap.name("id") else {
            return;
        };
        // An interpolated id is only known at build time.
        if let Some(key) = self.content.get(id.range())
            && !key.contains(r"\(")
        {
            let range = self.range(&id.range());
            self.invalid_budget
                .record_with(&mut self.invalid_declarations, || {
                    deps_core::InvalidDeclarationOccurrence {
                        range,
                        key: key.to_owned(),
                        reason: deps_core::InvalidDeclarationReason::MalformedCoordinate,
                    }
                });
        }
    }

    fn push(&mut self, full: std::ops::Range<usize>, dependency: SwiftDependency) {
        self.dependencies.extend(self.budget.admit(dependency));
        self.matched.insert(full);
    }

    /// Scans a registry form (`url:` or `id:` head) whose requirement `pin` extracts.
    fn scan_versioned<'h>(
        &mut self,
        captures: impl Iterator<Item = regex::Captures<'h>>,
        pin: PinForm,
    ) {
        let content = self.content;
        for cap in captures {
            let full = required(cap.get(0), content).span;
            if self.matched.contains(&full) {
                continue;
            }
            let Some((url_span, location)) = locate(&cap, content) else {
                self.report_invalid_id(&cap);
                self.matched.insert(full);
                continue;
            };
            let pin = pin(&cap, content);
            if !self.has_room(&full) {
                continue;
            }
            let name_range = self.range(&url_span);
            let (name, source, origin) =
                resolve_registry_source(location, name_range, &mut self.resolver);
            let dependency = SwiftDependency {
                name: name.into(),
                name_range,
                version_req: Some(pin.version_req.into()),
                version_range: Some(self.range(&pin.span)),
                version_literal: pin.literal,
                url: location.url().map(Into::into),
                source,
                requirement_form: SwiftRequirementForm::Version,
                origin,
            };
            self.push(full, dependency);
        }
    }

    /// Scans a `url:` form pinned to a branch or revision (group 1 is the URL, group 2 the ref).
    fn scan_url_ref<'h>(
        &mut self,
        captures: impl Iterator<Item = regex::Captures<'h>>,
        form: SwiftRequirementForm,
    ) {
        let content = self.content;
        for cap in captures {
            let full = required(cap.get(0), content).span;
            if self.matched.contains(&full) {
                continue;
            }
            let url = required(cap.get(1), content);
            let git_ref = required(cap.get(2), content);
            let identity = url_to_identity(url.text).unwrap_or_else(|| url.text.to_string());
            if !self.has_room(&full) {
                continue;
            }
            let dependency = SwiftDependency {
                name: identity.into(),
                name_range: self.range(&url.span),
                version_req: None,
                version_range: None,
                version_literal: None,
                url: Some(url.text.into()),
                source: DependencySource::Git {
                    url: url.text.to_string(),
                    rev: Some(git_ref.text.to_string()),
                },
                requirement_form: form,
                origin: SwiftOrigin::Declared,
            };
            self.push(full, dependency);
        }
    }

    /// Scans `.package(path: "...")`.
    fn scan_path<'h>(&mut self, captures: impl Iterator<Item = regex::Captures<'h>>) {
        let content = self.content;
        for cap in captures {
            let full = required(cap.get(0), content).span;
            if self.matched.contains(&full) {
                continue;
            }
            let path = required(cap.get(1), content);
            let name = std::path::Path::new(path.text)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(path.text)
                .to_string();
            if !self.has_room(&full) {
                continue;
            }
            let dependency = SwiftDependency {
                name: name.into(),
                name_range: self.range(&path.span),
                version_req: None,
                version_range: None,
                version_literal: None,
                url: None,
                source: DependencySource::Path {
                    path: path.text.to_string(),
                },
                requirement_form: SwiftRequirementForm::Path,
                origin: SwiftOrigin::Declared,
            };
            self.push(full, dependency);
        }
    }
}

fn parse_with_resolver(content: &str, uri: &Url, resolver: IdResolver<'_>) -> SwiftParseResult {
    // Offsets taken on `stripped` map straight back to `content`: stripping only replaces with
    // spaces (same byte length).
    let stripped = strip_comments(content);
    let mut state = ScanState {
        content,
        line_table: LineOffsetTable::new(content),
        matched: deps_core::MatchedSpans::default(),
        budget: deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT),
        resolver,
        dependencies: Vec::new(),
        invalid_declarations: Vec::new(),
        invalid_budget: deps_core::InvalidDeclarationBudget::new(
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT,
        ),
    };

    // 1. .package(url:|id: "...", .upToNextMajor(from: "..."))
    state.scan_versioned(
        RE_UP_TO_NEXT_MAJOR.captures_iter(&stripped),
        up_to_next_major_pin,
    );
    // 2. .package(url:|id: "...", .upToNextMinor(from: "..."))
    state.scan_versioned(
        RE_UP_TO_NEXT_MINOR.captures_iter(&stripped),
        up_to_next_minor_pin,
    );
    // 3. .package(url: "...", .exact("...")) / exact: "..."
    state.scan_versioned(
        RE_EXACT
            .captures_iter(&stripped)
            .chain(RE_EXACT_LABELLED.captures_iter(&stripped)),
        exact_pin,
    );
    // 4. .package(url: "...", "lower"..<"upper")
    state.scan_versioned(
        RE_RANGE_HALF_OPEN.captures_iter(&stripped),
        half_open_range_pin,
    );
    // 5. .package(url: "...", "lower"..."upper")
    state.scan_versioned(RE_RANGE_CLOSED.captures_iter(&stripped), closed_range_pin);
    // 6. .package(url: "...", from: "...")
    state.scan_versioned(RE_FROM.captures_iter(&stripped), from_pin);
    // 7. .package(url: "...", .branch("...")) / branch: "..."
    state.scan_url_ref(
        RE_URL_BRANCH
            .captures_iter(&stripped)
            .chain(RE_URL_BRANCH_LABELLED.captures_iter(&stripped)),
        SwiftRequirementForm::Branch,
    );
    // 8. .package(url: "...", .revision("...")) / revision: "..."
    state.scan_url_ref(
        RE_URL_REVISION
            .captures_iter(&stripped)
            .chain(RE_URL_REVISION_LABELLED.captures_iter(&stripped)),
        SwiftRequirementForm::Revision,
    );
    // 9. .package(path: "...")
    state.scan_path(RE_PATH.captures_iter(&stripped));

    SwiftParseResult {
        dependencies: state.dependencies,
        uri: uri.clone(),
        dependency_truncation: state.budget.truncation(),
        resolved_registries: state.resolver.used,
        blocked_registries: state.resolver.blocked,
        rejected_registries: state.resolver.rejected,
        invalid_declarations: state.invalid_declarations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_raw_string_literals_are_read_with_their_offsets() {
        let uri = deps_core::test_util::test_uri("/test/Package.swift");
        let content =
            r###".package(url: ##"https://github.com/vapor/vapor.git"##, exact: #"4.50.0"#)"###;
        let parsed = parse_package_swift(content, &uri);
        let [dependency] = parsed.dependencies.as_slice() else {
            panic!("expected one dependency");
        };
        assert_eq!(dependency.name.as_str(), "vapor/vapor");
        assert_eq!(dependency.version_literal.as_deref(), Some("4.50.0"));
        let column = u32::try_from(content.find("4.50.0").unwrap()).unwrap();
        assert_eq!(dependency.version_range.unwrap().start.character, column);
    }
    use deps_core::Dependency;
    use std::assert_matches;

    fn test_uri() -> Url {
        deps_core::test_util::test_uri("/test/Package.swift")
    }

    #[test]
    fn test_url_to_identity_https() {
        assert_eq!(
            url_to_identity("https://github.com/apple/swift-nio.git"),
            Some("apple/swift-nio".into())
        );
    }

    /// Regression for #979 critic M1: a trailing slash after `.git` (a valid, if unusual,
    /// clone URL) must not defeat the `.git`-suffix strip and leave it stuck onto `repo`.
    #[test]
    fn test_url_to_identity_git_suffix_with_trailing_slash() {
        assert_eq!(
            url_to_identity("https://github.com/apple/swift-nio.git/"),
            Some("apple/swift-nio".into())
        );
    }

    #[test]
    fn test_url_to_identity_no_git_suffix() {
        assert_eq!(
            url_to_identity("https://github.com/vapor/vapor"),
            Some("vapor/vapor".into())
        );
    }

    #[test]
    fn test_url_to_identity_ssh() {
        assert_eq!(
            url_to_identity("git@github.com:apple/swift-log.git"),
            Some("apple/swift-log".into())
        );
    }

    #[test]
    fn test_parse_from() {
        let content = r#"
let package = Package(
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.40.0"),
    ]
)
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name(), "apple/swift-nio");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some(">=2.40.0, <3.0.0")
        );
        assert!(dep.version_range().is_some());
    }

    #[test]
    fn test_parse_up_to_next_major() {
        let content = r#"
.package(url: "https://github.com/apple/swift-log", .upToNextMajor(from: "1.5.0"))
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name(), "apple/swift-log");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some(">=1.5.0, <2.0.0")
        );
    }

    #[test]
    fn test_parse_up_to_next_minor() {
        let content = r#"
.package(url: "https://github.com/apple/swift-metrics", .upToNextMinor(from: "2.3.0"))
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some(">=2.3.0, <2.4.0")
        );
    }

    #[test]
    fn test_parse_overflowing_bounds_keep_all_dependencies() {
        let content = r#"
.package(url: "https://github.com/apple/swift-log", from: "18446744073709551615.0.0"),
.package(url: "https://github.com/apple/swift-nio", .upToNextMinor(from: "2.18446744073709551615.0")),
.package(url: "https://github.com/apple/swift-metrics", .upToNextMajor(from: "18446744073709551615.0.0")),
.package(url: "https://github.com/apple/swift-crypto", from: "3.0.0")
"#;
        let result = parse_package_swift(content, &test_uri());
        let reqs: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.version_requirement().map(deps_core::VersionReq::as_str))
            .collect();
        assert_eq!(reqs.len(), 4);
        assert!(reqs.contains(&Some(">=18446744073709551615.0.0")));
        assert!(reqs.contains(&Some(">=2.18446744073709551615.0")));
        assert!(reqs.contains(&Some(">=3.0.0, <4.0.0")));
    }

    #[test]
    fn test_parse_exact() {
        let content = r#".package(url: "https://github.com/apple/swift-crypto", .exact("3.0.0"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0]
                .version_requirement()
                .map(deps_core::VersionReq::as_str),
            Some("=3.0.0")
        );
    }

    #[test]
    fn test_parse_exact_labelled() {
        let content = r#".package(url: "https://github.com/apple/swift-crypto", exact: "3.0.0")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("=3.0.0")
        );
        let range = dep.version_range().unwrap();
        let start = content.find("3.0.0").unwrap();
        assert_eq!(range.start.character as usize, start);
        assert_eq!(range.end.character as usize, start + "3.0.0".len());
    }

    #[test]
    fn test_parse_range_half_open() {
        let content = r#".package(url: "https://github.com/foo/bar", "1.0.0"..<"2.0.0")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0]
                .version_requirement()
                .map(deps_core::VersionReq::as_str),
            Some(">=1.0.0, <2.0.0")
        );
    }

    #[test]
    fn test_parse_range_closed() {
        let content = r#".package(url: "https://github.com/baz/qux", "1.0.0"..."1.9.9")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0]
                .version_requirement()
                .map(deps_core::VersionReq::as_str),
            Some(">=1.0.0, <=1.9.9")
        );
    }

    #[test]
    fn test_parse_branch() {
        let content = r#".package(url: "https://github.com/dev/tool", .branch("main"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.version_requirement(), None);
        assert_matches!(dep.source(), DependencySource::Git { .. });
    }

    #[test]
    fn test_parse_revision() {
        let content = r#".package(url: "https://github.com/dev/debug", .revision("abc123"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source(),
            DependencySource::Git { .. }
        );
    }

    #[test]
    fn test_parse_path() {
        let content = r#".package(path: "../LocalPackage")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source(),
            DependencySource::Path { .. }
        );
        assert_eq!(result.dependencies[0].name(), "LocalPackage");
    }

    #[test]
    fn test_strip_line_comments() {
        let content = r#"
// .package(url: "https://github.com/old/dep", from: "1.0.0")
.package(url: "https://github.com/real/dep", from: "3.0.0")
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "real/dep");
    }

    #[test]
    fn test_strip_block_comments() {
        let content = r#"
/* .package(url: "https://github.com/removed/dep", from: "2.0.0") */
.package(url: "https://github.com/real/dep", from: "3.0.0")
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "real/dep");
    }

    #[test]
    fn test_multiline_package() {
        let content = r#"
.package(
    url: "https://github.com/apple/swift-nio.git",
    from: "2.40.0"
)
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "apple/swift-nio");
    }

    #[test]
    fn test_multiple_dependencies() {
        let content = r#"
.package(url: "https://github.com/apple/swift-nio.git", from: "2.40.0"),
.package(url: "https://github.com/vapor/vapor", from: "4.89.0"),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 2);
    }

    #[test]
    fn test_empty_content() {
        let result = parse_package_swift("", &test_uri());
        assert!(result.dependencies.is_empty());
    }

    mod registry_context {
        use super::*;
        use crate::config::{SwiftParseContext, UserConfigPath};
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
        use std::sync::Arc;

        const MANIFEST: &str = r#".package(id: "Acme.Net", from: "1.0.0")"#;

        struct Workspace {
            dir: tempfile::TempDir,
        }

        impl Workspace {
            fn with_project_registries(json: &str) -> Self {
                let dir = tempfile::tempdir().unwrap();
                let config = dir.path().join(".swiftpm/configuration/registries.json");
                std::fs::create_dir_all(config.parent().unwrap()).unwrap();
                std::fs::write(config, json).unwrap();
                Self { dir }
            }

            fn uri(&self) -> Url {
                Url::from_file_path(self.dir.path().join("Package.swift")).unwrap()
            }

            fn context(&self, access: WorkspaceRegistryAccess) -> SwiftParseContext {
                SwiftParseContext::new(
                    Arc::new(RegistryAccessPolicy::new(access)),
                    Arc::default(),
                    UserConfigPath::Path(deps_core::config_trust::OperatorPath::for_test(
                        self.dir.path().join("no-user-tier.json"),
                    )),
                    None,
                )
            }
        }

        fn registries(url: &str) -> String {
            format!(r#"{{"registries": {{"[default]": {{"url": "{url}"}}}}, "version": 1}}"#)
        }

        #[test]
        fn test_id_dependency_resolves_to_the_configured_registry() {
            let ws = Workspace::with_project_registries(&registries("https://swift.acme.dev/api"));
            let ctx = ws.context(WorkspaceRegistryAccess::PublicOnly);
            let result = parse_package_swift_with_context(MANIFEST, &ws.uri(), &ctx);

            assert_eq!(result.dependencies.len(), 1);
            assert_eq!(
                result.dependencies[0].source,
                DependencySource::AlternateRegistry {
                    index: "https://swift.acme.dev/api".into(),
                    mirrors_public_registry: false,
                }
            );
            assert!(result.dependencies[0].url.is_none());
            assert_eq!(result.resolved_registries.len(), 1);
            assert!(result.blocked_registries.is_empty());
            assert!(result.rejected_registries.is_empty());
        }

        #[test]
        fn test_id_dependency_without_a_matching_entry_keeps_the_canonical_scope() {
            let ws = Workspace::with_project_registries(
                r#"{"registries": {"other": {"url": "https://other.dev"}}, "version": 1}"#,
            );
            let ctx = ws.context(WorkspaceRegistryAccess::PublicOnly);
            let result = parse_package_swift_with_context(MANIFEST, &ws.uri(), &ctx);
            assert_eq!(
                result.dependencies[0].source,
                DependencySource::CustomRegistry { url: "acme".into() }
            );
            assert!(result.resolved_registries.is_empty());
        }

        #[test]
        fn test_blocked_registry_is_reported_at_the_id_literal() {
            let ws = Workspace::with_project_registries(&registries("https://10.0.0.5"));
            let ctx = ws.context(WorkspaceRegistryAccess::PublicOnly);
            let result = parse_package_swift_with_context(MANIFEST, &ws.uri(), &ctx);

            assert_eq!(result.blocked_registries.len(), 1);
            assert_eq!(result.blocked_registries[0].declaration_key, "[default]");
            assert_eq!(
                result.blocked_registries[0].range,
                result.dependencies[0].name_range
            );
            assert_eq!(
                deps_core::ParseResult::blocked_registries(&result).len(),
                1,
                "the trait method must expose the field"
            );
            assert_matches!(
                result.dependencies[0].source,
                DependencySource::CustomRegistry { .. }
            );
        }

        #[test]
        fn test_rejected_registry_is_reported_and_its_userinfo_redacted() {
            let ws = Workspace::with_project_registries(&registries(
                "https://user:hunter2@swift.acme.dev",
            ));
            let ctx = ws.context(WorkspaceRegistryAccess::PublicOnly);
            let result = parse_package_swift_with_context(MANIFEST, &ws.uri(), &ctx);

            assert_eq!(result.rejected_registries.len(), 1);
            assert!(result.blocked_registries.is_empty());
            assert!(!format!("{:?}", result.dependencies[0].source).contains("hunter2"));
            assert_eq!(
                deps_core::ParseResult::rejected_registries(&result).len(),
                1
            );
        }

        #[test]
        fn test_unusable_tier_leaves_every_id_unresolved() {
            let ws = Workspace::with_project_registries("not json");
            let ctx = ws.context(WorkspaceRegistryAccess::PublicOnly);
            let result = parse_package_swift_with_context(MANIFEST, &ws.uri(), &ctx);
            assert_matches!(
                result.dependencies[0].source,
                DependencySource::CustomRegistry { .. }
            );
            assert!(result.resolved_registries.is_empty());
        }

        #[test]
        fn test_manifest_without_id_dependencies_does_no_registry_file_io() {
            let ws = Workspace::with_project_registries(&registries("https://swift.acme.dev"));
            let ctx = ws.context(WorkspaceRegistryAccess::PublicOnly);
            let manifest = r#".package(url: "https://github.com/apple/swift-nio", from: "2.0.0")"#;
            let (result, probes) = deps_core::fs_probe::measure(|| {
                parse_package_swift_with_context(manifest, &ws.uri(), &ctx)
            });
            assert_eq!(result.dependencies.len(), 1);
            assert_eq!(probes, deps_core::fs_probe::ProbeCounts::default());
        }

        #[test]
        fn test_unconfigured_parse_never_resolves_an_id() {
            let result = parse_package_swift(MANIFEST, &test_uri());
            assert_eq!(
                result.dependencies[0].source,
                DependencySource::CustomRegistry { url: "acme".into() }
            );
        }
    }

    #[test]
    fn test_next_major() {
        assert_eq!(next_major("2"), Some(3));
        assert_eq!(next_major("2.40.0"), Some(3));
        assert_eq!(next_major("0"), Some(1));
        assert_eq!(next_major("18446744073709551615.0.0"), None);
        assert_eq!(next_major("abc"), None);
    }

    #[test]
    fn test_next_minor() {
        assert_eq!(next_minor("2", "3").as_deref(), Some("2.4.0"));
        assert_eq!(next_minor("1", "4").as_deref(), Some("1.5.0"));
        assert_eq!(next_minor("2", "18446744073709551615"), None);
        assert_eq!(next_minor("abc", "1"), None);
    }

    // --- url_to_identity edge cases ---

    #[test]
    fn test_url_to_identity_single_segment_returns_none() {
        assert_eq!(url_to_identity("https://github.com/singlerepo"), None);
    }

    #[test]
    fn test_url_to_identity_non_github_host_returns_none() {
        // #979: a non-GitHub host must never be coerced into a GitHub owner/repo
        // identity — this crate's registry only resolves GitHub `owner/repo` pairs via
        // the GitHub API, so doing so would query an unrelated, attacker-nameable
        // GitHub repository with the user's GITHUB_TOKEN attached.
        assert_eq!(url_to_identity("https://gitlab.com/myorg/myrepo"), None);
    }

    #[test]
    fn test_url_to_identity_self_hosted_git_returns_none() {
        assert_eq!(
            url_to_identity("https://git.example.internal/myorg/myrepo.git"),
            None
        );
    }

    #[test]
    fn test_url_to_identity_ssh_non_github_host_returns_none() {
        assert_eq!(url_to_identity("git@gitlab.com:myorg/myrepo.git"), None);
    }

    #[test]
    fn test_url_to_identity_www_github_host() {
        assert_eq!(
            url_to_identity("https://www.github.com/apple/swift-nio.git"),
            Some("apple/swift-nio".into())
        );
    }

    #[test]
    fn test_url_to_identity_uppercase_github_host() {
        assert_eq!(
            url_to_identity("https://GitHub.com/apple/swift-nio.git"),
            Some("apple/swift-nio".into())
        );
    }

    #[test]
    fn test_url_to_identity_lookalike_host_suffix_returns_none() {
        // A host that merely ends with "github.com" is not GitHub.
        assert_eq!(
            url_to_identity("https://github.com.evil.example/owner/repo"),
            None
        );
    }

    #[test]
    fn test_url_to_identity_userinfo_spoof_returns_none() {
        // The real host here is "evil.example" — "github.com" is just userinfo, a
        // classic URL-confusion trick. Must resolve by the real (parsed) host only.
        assert_eq!(
            url_to_identity("https://github.com@evil.example/owner/repo"),
            None
        );
    }

    #[test]
    fn test_url_to_identity_ssh_no_git_suffix() {
        assert_eq!(
            url_to_identity("git@github.com:apple/swift-log"),
            Some("apple/swift-log".into())
        );
    }

    #[test]
    fn test_url_to_identity_empty_string() {
        assert_eq!(url_to_identity(""), None);
    }

    // --- strip_comments edge cases ---

    #[test]
    fn test_comment_inside_string_not_stripped() {
        let content = r#".package(url: "https://github.com/foo/bar", from: "1.0.0")"#;
        let result = parse_package_swift(content, &test_uri());
        // The URL's "://" should not confuse the comment stripper.
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "foo/bar");
    }

    #[test]
    fn test_escaped_quote_inside_string() {
        // Package.swift doesn't typically use escapes in URLs, but the stripper must
        // handle them without panicking.
        let content = "let s = \"hello \\\"world\\\"\"\n.package(url: \"https://github.com/a/b\", from: \"1.0.0\")";
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "a/b");
    }

    #[test]
    fn test_block_comment_multiline_stripped() {
        let content = "/*\n.package(url: \"https://github.com/removed/pkg\", from: \"1.0.0\")\n*/\n.package(url: \"https://github.com/real/pkg\", from: \"2.0.0\")";
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "real/pkg");
    }

    // --- parser: registry-form dependencies with no GitHub identity fall back to a
    // non-resolvable Git source instead of vanishing (#979 critic S1) ---

    /// Asserts the shared #979 fallback shape: the dependency stays visible under the raw
    /// URL as its name, tagged `DependencySource::Git` (never queried against GitHub, since
    /// `EcosystemFormatter::can_resolve_source` defaults to `Registry`-only), but the
    /// version requirement declared in the manifest is still preserved for display.
    fn assert_git_fallback(dep: &SwiftDependency, url_str: &str) {
        assert_eq!(dep.name(), url_str);
        assert_matches!(dep.source(), DependencySource::Git { .. });
    }

    #[test]
    fn test_parse_from_non_identity_url_falls_back_to_git_source() {
        let content = r#".package(url: "https://example.com/onlyone", from: "1.0.0")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_git_fallback(&result.dependencies[0], "https://example.com/onlyone");
        assert_eq!(
            result.dependencies[0]
                .version_requirement()
                .map(deps_core::VersionReq::as_str),
            Some(">=1.0.0, <2.0.0")
        );
    }

    #[test]
    fn test_parse_exact_non_identity_url_falls_back_to_git_source() {
        let content = r#".package(url: "https://example.com/onlyone", .exact("2.0.0"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_git_fallback(&result.dependencies[0], "https://example.com/onlyone");
    }

    #[test]
    fn test_parse_range_half_open_non_identity_falls_back_to_git_source() {
        let content = r#".package(url: "https://example.com/onlyone", "1.0.0"..<"2.0.0")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_git_fallback(&result.dependencies[0], "https://example.com/onlyone");
    }

    #[test]
    fn test_parse_range_closed_non_identity_falls_back_to_git_source() {
        let content = r#".package(url: "https://example.com/onlyone", "1.0.0"..."2.0.0")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_git_fallback(&result.dependencies[0], "https://example.com/onlyone");
    }

    #[test]
    fn test_parse_up_to_next_major_non_identity_falls_back_to_git_source() {
        let content =
            r#".package(url: "https://example.com/onlyone", .upToNextMajor(from: "1.0.0"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_git_fallback(&result.dependencies[0], "https://example.com/onlyone");
    }

    #[test]
    fn test_parse_up_to_next_minor_non_identity_falls_back_to_git_source() {
        let content =
            r#".package(url: "https://example.com/onlyone", .upToNextMinor(from: "1.0.0"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_git_fallback(&result.dependencies[0], "https://example.com/onlyone");
    }

    /// Regression for #979: a registry-form (`from:`) dependency declared against a
    /// non-GitHub host (here GitLab) must never be resolved into a `Dependency` whose
    /// identity is queried against an unrelated GitHub repository — it stays visible as a
    /// non-resolvable `Git`-sourced dependency under its raw URL instead.
    #[test]
    fn test_parse_from_non_github_host_falls_back_to_git_source() {
        let content = r#".package(url: "https://gitlab.com/myorg/myrepo", from: "1.0.0")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_git_fallback(&result.dependencies[0], "https://gitlab.com/myorg/myrepo");
        assert_eq!(
            result.dependencies[0]
                .version_requirement()
                .map(deps_core::VersionReq::as_str),
            Some(">=1.0.0, <2.0.0")
        );
    }

    // --- branch/revision fallback to raw URL when no identity ---

    #[test]
    fn test_parse_branch_non_identity_url_uses_raw() {
        let content = r#".package(url: "https://example.com/onlyone", .branch("main"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "https://example.com/onlyone");
    }

    #[test]
    fn test_parse_revision_non_identity_url_uses_raw() {
        let content = r#".package(url: "https://example.com/onlyone", .revision("abc123"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "https://example.com/onlyone");
    }

    /// Regression for #979: a `.branch(...)` dependency on a non-GitHub host must fall
    /// back to the raw URL for display, never a fabricated `owner/repo` GitHub identity.
    /// These forms carry `DependencySource::Git`, so they were never registry-resolvable
    /// via GitHub regardless — this only guards the display/lockfile-matching identity.
    #[test]
    fn test_parse_branch_non_github_host_uses_raw_url() {
        let content = r#".package(url: "https://gitlab.com/myorg/myrepo", .branch("main"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name(),
            "https://gitlab.com/myorg/myrepo"
        );
    }

    // --- path: nested directory name extraction ---

    #[test]
    fn test_parse_path_nested() {
        let content = r#".package(path: "../Packages/MyLib")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "MyLib");
    }

    #[test]
    fn test_parse_path_absolute() {
        let content = r#".package(path: "/Users/dev/my-package")"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "my-package");
    }

    // --- multiline for all patterns ---

    #[test]
    fn test_multiline_up_to_next_major() {
        let content = r#"
.package(
    url: "https://github.com/apple/swift-log",
    .upToNextMajor(from: "1.5.0")
)
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0]
                .version_requirement()
                .map(deps_core::VersionReq::as_str),
            Some(">=1.5.0, <2.0.0")
        );
    }

    #[test]
    fn test_multiline_exact() {
        let content = r#"
.package(
    url: "https://github.com/apple/swift-crypto",
    .exact("3.0.0")
)
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0]
                .version_requirement()
                .map(deps_core::VersionReq::as_str),
            Some("=3.0.0")
        );
    }

    #[test]
    fn test_multiline_exact_labelled() {
        let content = "\n.package(\n    url: \"https://github.com/apple/swift-crypto\",\n    exact : \"3.0.0\"\n)\n";
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("=3.0.0")
        );
        let range = dep.version_range().unwrap();
        assert_eq!(range.start.line, 3);
        assert_eq!(range.start.character, 13);
        assert_eq!(range.end.character, 18);
    }

    #[test]
    fn test_mixed_exact_forms_each_get_own_requirement() {
        let content = r#"dependencies: [
    .package(url: "https://github.com/apple/swift-crypto", .exact("3.0.0")),
    .package(url: "https://github.com/apple/swift-nio", exact: "2.1.0"),
    .package(url: "https://github.com/apple/swift-log", exact: "1.5.4"),
]"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 3);
        for (dep, (line, ver)) in
            result
                .dependencies
                .iter()
                .zip([(1, "3.0.0"), (2, "2.1.0"), (3, "1.5.4")])
        {
            assert_eq!(
                dep.version_requirement().map(deps_core::VersionReq::as_str),
                Some(format!("={ver}").as_str())
            );
            let range = dep.version_range().unwrap();
            assert_eq!(range.start.line, line);
            let text = content.lines().nth(line as usize).unwrap();
            assert_eq!(
                text.get(range.start.character as usize..range.end.character as usize),
                Some(ver)
            );
        }
    }

    // --- version range position tracking ---

    #[test]
    fn test_version_range_present_for_registry_deps() {
        let content = r#".package(url: "https://github.com/foo/bar", from: "1.0.0")"#;
        let result = parse_package_swift(content, &test_uri());
        assert!(result.dependencies[0].version_range().is_some());
    }

    #[test]
    fn test_version_range_absent_for_branch_deps() {
        let content = r#".package(url: "https://github.com/foo/bar", .branch("main"))"#;
        let result = parse_package_swift(content, &test_uri());
        assert!(result.dependencies[0].version_range().is_none());
    }

    #[test]
    fn test_version_range_absent_for_path_deps() {
        let content = r#".package(path: "../MyLib")"#;
        let result = parse_package_swift(content, &test_uri());
        assert!(result.dependencies[0].version_range().is_none());
    }

    // --- version_literal / literal-span guard (#367) ---

    /// Slices `content` over a single-line LSP `Range` — mirrors
    /// `deps_core::lsp_helpers`'s private `slice_for_range`, reimplemented here since
    /// that helper isn't public. Every fixture below is single-line ASCII, so character
    /// offsets equal byte offsets.
    #[expect(clippy::string_slice, reason = "single-line ASCII fixture")]
    fn slice(content: &str, range: Range) -> &str {
        assert_eq!(
            range.start.line, range.end.line,
            "fixture must be single-line"
        );
        let line = content.lines().nth(range.start.line as usize).unwrap();
        &line[range.start.character as usize..range.end.character as usize]
    }

    /// Regression for #367: `deps-swift`'s registry-form dependencies all synthesize a
    /// `version_req` comparator string that never equals the bare literal `version_range`
    /// spans (e.g. `.exact("4.50.0")` -> requirement `"=4.50.0"`, range `"4.50.0"`). The
    /// literal-span guard in `generate_code_actions`/`collect_update_all_edits` must
    /// instead compare against `version_literal()`, which this test proves equals exactly
    /// what `version_range()` slices to, for every **single-literal** registry-form
    /// syntax (`.upToNextMajor`, `.upToNextMinor`, `.exact`, `from:`). The two-literal
    /// range forms (`..<`/`...`) are deliberately excluded — see
    /// `test_version_literal_is_none_for_range_forms` below (#367 C1).
    #[test]
    fn test_version_literal_matches_version_range_slice_for_every_registry_syntax() {
        let cases: &[(&str, &str)] = &[
            (
                r#".package(url: "https://github.com/apple/swift-log", .upToNextMajor(from: "1.5.0"))"#,
                "1.5.0",
            ),
            (
                r#".package(url: "https://github.com/apple/swift-metrics", .upToNextMinor(from: "2.3.0"))"#,
                "2.3.0",
            ),
            (
                r#".package(url: "https://github.com/apple/swift-crypto", .exact("3.0.0"))"#,
                "3.0.0",
            ),
            (
                r#".package(url: "https://github.com/apple/swift-nio.git", from: "2.40.0")"#,
                "2.40.0",
            ),
        ];

        for (content, expected_literal) in cases {
            let result = parse_package_swift(content, &test_uri());
            assert_eq!(result.dependencies.len(), 1, "fixture: {content}");
            let dep = &result.dependencies[0];

            assert_eq!(
                dep.version_literal(),
                Some(*expected_literal),
                "fixture: {content}"
            );

            let version_range = dep
                .version_range()
                .expect("registry dep has a version_range");
            let slice = slice(content, version_range);
            assert_eq!(
                slice,
                dep.version_literal().unwrap(),
                "version_range must slice to exactly version_literal: {content}"
            );
            assert_ne!(
                slice,
                dep.version_requirement().unwrap().as_str(),
                "the synthesized version_req must diverge from the bare literal, or this \
                 fixture no longer exercises the bug #367 fixed: {content}"
            );
        }
    }

    /// Regression for #367 critic finding C1: `version_range` for a `..<`/`...` range
    /// dependency spans only the *lower* bound literal — reporting that as
    /// `version_literal` would let the literal-span guard pass and rewrite the lower
    /// bound alone, inverting the range (e.g. `"1.0.0"..<"2.0.0"` ->
    /// `"3.5.0"..<"2.0.0"`), which traps SwiftPM. `version_literal` must stay `None` for
    /// both range forms so the guard keeps failing closed, exactly as it did before
    /// `version_literal` existed.
    #[test]
    fn test_version_literal_is_none_for_range_forms() {
        for content in [
            r#".package(url: "https://github.com/foo/bar", "1.0.0"..<"2.0.0")"#,
            r#".package(url: "https://github.com/baz/qux", "1.0.0"..."1.9.9")"#,
        ] {
            let result = parse_package_swift(content, &test_uri());
            let dep = &result.dependencies[0];
            assert_eq!(dep.version_literal(), None, "{content}");
            // Still a registry dep with a version_range to (safely) decline to edit.
            assert!(dep.version_range().is_some(), "{content}");
            assert!(dep.version_requirement().is_some(), "{content}");
        }
    }

    #[test]
    fn test_version_literal_absent_for_branch_revision_path_deps() {
        for content in [
            r#".package(url: "https://github.com/dev/tool", .branch("main"))"#,
            r#".package(url: "https://github.com/dev/debug", .revision("abc123"))"#,
            r#".package(path: "../MyLib")"#,
        ] {
            let result = parse_package_swift(content, &test_uri());
            assert_eq!(result.dependencies[0].version_literal(), None, "{content}");
        }
    }

    const GH: &str = "https://github.com/apple/swift-nio.git";

    fn parse_one(requirement: &str) -> SwiftDependency {
        let content = format!(".package(url: \"{GH}\", {requirement})");
        let mut deps = parse_package_swift(&content, &test_uri()).dependencies;
        assert_eq!(deps.len(), 1, "no dependency parsed from: {content}");
        deps.remove(0)
    }

    /// Regression for #1673: a trailing comma after the last argument, for every form.
    #[test]
    fn test_trailing_comma_every_form() {
        let cases: [(&str, Option<&str>); 11] = [
            (r#"from: "2.40.0","#, Some(">=2.40.0, <3.0.0")),
            (
                r#".upToNextMajor(from: "2.40.0"),"#,
                Some(">=2.40.0, <3.0.0"),
            ),
            (
                r#".upToNextMajor(from: "2.40.0",),"#,
                Some(">=2.40.0, <3.0.0"),
            ),
            (
                r#".upToNextMinor(from: "2.40.0"),"#,
                Some(">=2.40.0, <2.41.0"),
            ),
            (r#".exact("2.40.0"),"#, Some("=2.40.0")),
            (r#"exact: "2.40.0","#, Some("=2.40.0")),
            (r#""1.0.0"..<"2.0.0","#, Some(">=1.0.0, <2.0.0")),
            (r#""1.0.0"..."2.0.0","#, Some(">=1.0.0, <=2.0.0")),
            (r#".branch("main"),"#, None),
            (r#".revision("abc123"),"#, None),
            ("branch: \"main\"\n  ,\n", None),
        ];
        for (requirement, expected) in cases {
            let dep = parse_one(requirement);
            assert_eq!(
                dep.version_requirement().map(deps_core::VersionReq::as_str),
                expected,
                "{requirement}"
            );
        }
    }

    #[test]
    fn test_trailing_comma_path() {
        let result = parse_package_swift(r#".package(path: "../Local",)"#, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "Local");
    }

    #[test]
    fn test_trailing_comma_multiline_positions() {
        let content = "let p = [\n    .package(\n        url: \"https://github.com/apple/swift-nio.git\",\n        exact: \"2.40.0\",\n    ),\n]";
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        let vr = dep.version_range.unwrap();
        assert_eq!((vr.start.line, vr.start.character), (3, 16));
        assert_eq!((vr.end.line, vr.end.character), (3, 22));
        assert_eq!(dep.version_literal.as_deref(), Some("2.40.0"));
        assert_eq!(dep.name_range.start.line, 2);
    }

    #[test]
    fn test_exact_labelled() {
        let dep = parse_one(r#"exact: "3.0.0""#);
        assert_eq!(dep.name(), "apple/swift-nio");
        assert_eq!(dep.version_literal.as_deref(), Some("3.0.0"));
        assert!(dep.version_range.is_some());
    }

    /// Regression for #1672: labelled `branch:` is a Git-pinned dep with no version requirement.
    #[test]
    fn test_branch_labelled() {
        let dep = parse_one(r#"branch: "main""#);
        assert_eq!(dep.name(), "apple/swift-nio");
        assert_eq!(dep.version_requirement(), None);
        assert!(dep.version_range.is_none());
        assert_matches!(
            dep.source(),
            DependencySource::Git { rev: Some(rev), .. } if rev == "main"
        );
    }

    #[test]
    fn test_revision_labelled() {
        let dep = parse_one(r#"revision: "abc123""#);
        assert_eq!(dep.version_requirement(), None);
        assert!(dep.version_range.is_none());
        assert_matches!(
            dep.source(),
            DependencySource::Git { rev: Some(rev), .. } if rev == "abc123"
        );
    }

    #[test]
    fn test_legacy_name_label_before_url() {
        let content = format!(r#".package(name: "NIO", url: "{GH}", from: "2.40.0")"#);
        let result = parse_package_swift(&content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name(), "apple/swift-nio");
        assert_eq!(dep.url, Some(GH.into()));
        assert_eq!(
            dep.name_range.start.character as usize,
            content.find(GH).unwrap()
        );
    }

    #[test]
    fn test_legacy_name_label_before_url_with_trailing_comma() {
        let content = format!(r#".package(name: "x", url: "{GH}", branch: "dev",)"#);
        let result = parse_package_swift(&content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source(),
            DependencySource::Git { rev: Some(rev), .. } if rev == "dev"
        );
    }

    #[test]
    fn test_legacy_name_label_path() {
        let result = parse_package_swift(r#".package(name: "L", path: "../Local")"#, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name(), "Local");
    }

    #[test]
    fn test_mixed_forms_in_one_manifest() {
        let content = r#"
.package(url: "https://github.com/a/one", branch: "main",),
.package(name: "Two", url: "https://github.com/b/two", exact: "1.0.0"),
.package(url: "https://github.com/c/three", revision: "deadbeef"),
.package(url: "https://github.com/d/four", from: "1.2.3",),
"#;
        let result = parse_package_swift(content, &test_uri());
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 4);
        let names: Vec<&str> = deps.iter().map(|d| Dependency::name(d).as_str()).collect();
        assert!(names.contains(&"a/one"));
        assert!(names.contains(&"b/two"));
        assert!(names.contains(&"c/three"));
        assert!(names.contains(&"d/four"));
        let rev_of = |name: &str| {
            let DependencySource::Git { rev, .. } =
                deps.iter().find(|d| d.name() == name).unwrap().source()
            else {
                panic!("{name} is not a Git dependency");
            };
            rev
        };
        assert_eq!(rev_of("a/one").as_deref(), Some("main"));
        assert_eq!(rev_of("c/three").as_deref(), Some("deadbeef"));
        let literal_of = |name: &str| {
            deps.iter()
                .find(|d| d.name() == name)
                .unwrap()
                .version_literal
                .clone()
        };
        assert_eq!(literal_of("b/two").as_deref(), Some("1.0.0"));
        assert_eq!(literal_of("d/four").as_deref(), Some("1.2.3"));
    }

    #[test]
    fn test_trailing_comma_then_line_comment_and_crlf() {
        for content in [
            ".package(url: \"https://github.com/a/b\", from: \"1.0.0\", // c\n)",
            ".package(url: \"https://github.com/a/b\",\r\n    from: \"1.0.0\", // c\r\n)",
        ] {
            let result = parse_package_swift(content, &test_uri());
            assert_eq!(result.dependencies.len(), 1, "{content:?}");
            assert_eq!(
                result.dependencies[0].version_literal.as_deref(),
                Some("1.0.0")
            );
        }
    }

    #[test]
    fn test_parse_with_trailing_traits_all_forms() {
        let content = r#"
let package = Package(
    dependencies: [
        .package(url: "https://github.com/a/from", from: "1.0.0", traits: ["X"]),
        .package(url: "https://github.com/a/major", .upToNextMajor(from: "2.1.0"), traits: []),
        .package(url: "https://github.com/a/minor", .upToNextMinor(from: "3.1.0"), traits: [.defaults, "Y"]),
        .package(url: "https://github.com/a/exact", exact: "4.0.0", traits: ["X"]),
        .package(url: "https://github.com/a/dotexact", .exact("5.0.0"), traits: ["X"]),
        .package(url: "https://github.com/a/half", "1.0.0"..<"2.0.0", traits: ["X"]),
        .package(url: "https://github.com/a/closed", "1.0.0"..."2.0.0", traits: ["X"]),
        .package(url: "https://github.com/a/branch", .branch("main"), traits: ["X"]),
        .package(url: "https://github.com/a/rev", .revision("abc123"), traits: ["X"]),
    ]
)
"#;
        let result = parse_package_swift(content, &test_uri());
        let names: Vec<&str> = result
            .dependencies
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(result.dependencies.len(), 9, "{names:?}");
        let from = result
            .dependencies
            .iter()
            .find(|d| d.name.as_str() == "a/from")
            .unwrap();
        assert_eq!(from.version_literal.as_deref(), Some("1.0.0"));
        let exact = result
            .dependencies
            .iter()
            .find(|d| d.name.as_str() == "a/exact")
            .unwrap();
        assert_eq!(exact.version_literal.as_deref(), Some("4.0.0"));
    }

    #[test]
    fn test_parse_multiline_traits_with_nested_conditions() {
        let content = r#"
let package = Package(
    dependencies: [
        .package(
            url: "https://github.com/apple/swift-nio.git",
            from: "2.40.0",
            traits: [
                .defaults,
                .trait(name: "Extra", condition: .when(traits: ["Base"])),
                "Plain"
            ]
        ),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.5.0"),
    ]
)
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 2);
        let nio = &result.dependencies[0];
        assert_eq!(nio.name.as_str(), "apple/swift-nio");
        assert_eq!(nio.version_literal.as_deref(), Some("2.40.0"));
        assert_eq!(nio.version_range.unwrap().start.line, 5);
    }

    fn dep<'a>(r: &'a SwiftParseResult, name: &str) -> &'a SwiftDependency {
        r.dependencies
            .iter()
            .find(|d| d.name.as_str() == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    }

    #[test]
    fn test_parse_path_with_traits() {
        let content = r#"
let package = Package(
    dependencies: [
        .package(path: "../Local", traits: ["X"]),
        .package(
            path: "../Other",
            traits: [.defaults, .trait(name: "E", condition: .when(traits: ["B"]))]
        ),
    ]
)
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 2);
        assert_matches!(&dep(&result, "Local").source, DependencySource::Path { path } if path == "../Local");
        assert_matches!(&dep(&result, "Other").source, DependencySource::Path { path } if path == "../Other");
    }

    #[test]
    fn test_traits_version_ranges_point_at_literals() {
        let content = r#"
        .package(url: "https://github.com/a/from", from: "1.0.0", traits: ["X"]),
        .package(url: "https://github.com/a/major", .upToNextMajor(from: "2.1.0"), traits: ["X"]),
        .package(url: "https://github.com/a/exact", exact: "4.0.0", traits: ["X"]),
        .package(url: "https://github.com/a/half", "1.0.0"..<"2.0.0", traits: ["X"]),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 4);
        let lines: Vec<&str> = content.lines().collect();
        for (name, literal) in [
            ("a/from", "1.0.0"),
            ("a/major", "2.1.0"),
            ("a/exact", "4.0.0"),
            ("a/half", "1.0.0"),
        ] {
            let range = dep(&result, name).version_range.unwrap();
            let line = lines[range.start.line as usize];
            let start = range.start.character as usize;
            let end = range.end.character as usize;
            assert_eq!(line.get(start..end), Some(literal), "{name}");
        }
    }

    #[test]
    fn test_traits_with_comments_and_strings_containing_delimiters() {
        let content = r#"
        .package(
            url: "https://github.com/a/one", // pin
            from: "1.0.0",
            traits: [
                // "]" in a comment
                "we,ird]name", /* ) */ "B"
            ]
        ),
        .package(url: "https://github.com/a/two", from: "2.0.0"),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 2);
        assert_eq!(
            dep(&result, "a/one").version_literal.as_deref(),
            Some("1.0.0")
        );
    }

    #[test]
    fn test_traits_arbitrary_nesting_and_non_literal_values() {
        let content = r#"
        .package(url: "https://github.com/a/deep", from: "1.0.0", traits: [[["X"]]]),
        .package(url: "https://github.com/a/cond", from: "2.0.0", traits: [.trait(name: "T", condition: .when(traits: [.trait(name: "U", condition: .when(traits: ["V"]))]))]),
        .package(url: "https://github.com/a/var", from: "3.0.0", traits: myTraits),
        .package(url: "https://github.com/a/set", from: "4.0.0", traits: Set(["A"])),
        .package(path: "../Local", traits: myTraits),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 5);
        for (name, ver) in [
            ("a/deep", "1.0.0"),
            ("a/cond", "2.0.0"),
            ("a/var", "3.0.0"),
            ("a/set", "4.0.0"),
        ] {
            assert_eq!(dep(&result, name).version_literal.as_deref(), Some(ver));
        }
        assert!(
            result
                .dependencies
                .iter()
                .any(|d| d.name.as_str() == "Local")
        );
    }

    #[test]
    fn test_unclosed_traits_does_not_swallow_following_entries() {
        let content = r#"
        .package(url: "https://github.com/a/one", from: "1.0.0", traits: [
        .package(url: "https://github.com/a/two", from: "2.0.0"),
        .package(url: "https://github.com/a/three", .upToNextMajor(from: "3.0.0")),
    ]
)
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 3);
        let lines: Vec<&str> = content.lines().collect();
        for (name, literal) in [("a/one", "1.0.0"), ("a/two", "2.0.0"), ("a/three", "3.0.0")] {
            let range = dep(&result, name).version_range.unwrap();
            let line = lines[range.start.line as usize];
            assert_eq!(
                line.get(range.start.character as usize..range.end.character as usize),
                Some(literal),
                "{name}"
            );
        }
    }

    #[test]
    fn test_unclosed_traits_as_last_entry_and_at_eof() {
        let last = "        .package(url: \"https://github.com/a/one\", from: \"1.0.0\", traits: [\n    ]\n)\n";
        assert_eq!(parse_package_swift(last, &test_uri()).dependencies.len(), 1);
        let eof = ".package(url: \"https://github.com/a/one\", from: \"1.0.0\", traits:";
        assert_eq!(parse_package_swift(eof, &test_uri()).dependencies.len(), 1);
    }

    #[test]
    fn test_traits_terminator_inside_strings_and_multiline() {
        let content = r#"
        .package(
            url: "https://github.com/a/one",
            from: "1.0.0"
            ,
            traits
            : ["a)b", ", traits: [", "]"]
        ),
        .package(url: "https://github.com/a/two", from: "2.0.0"),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 2);
        assert_eq!(
            dep(&result, "a/one").version_literal.as_deref(),
            Some("1.0.0")
        );
        assert_eq!(
            dep(&result, "a/two").version_literal.as_deref(),
            Some("2.0.0")
        );
    }

    #[test]
    fn test_registry_id_forms() {
        let content = r#"
        .package(id: "mona.from", from: "1.0.0"),
        .package(id: "mona.major", .upToNextMajor(from: "2.1.0")),
        .package(id: "mona.minor", .upToNextMinor(from: "3.1.0"), traits: ["X"]),
        .package(id: "mona.exact", exact: "4.0.0",),
        .package(id: "mona.half", "1.0.0"..<"2.0.0"),
        .package(
            id: "mona.closed",
            "1.0.0"..."2.0.0",
            traits: [.defaults]
        ),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 6);
        let lines: Vec<&str> = content.lines().collect();
        for d in &result.dependencies {
            assert_eq!(
                d.source,
                DependencySource::CustomRegistry { url: "mona".into() }
            );
            assert!(d.url.is_none());
        }
        assert_eq!(
            dep(&result, "mona.minor")
                .version_req
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some(">=3.1.0, <3.2.0")
        );
        for (name, literal, slice) in [
            ("mona.from", Some("1.0.0"), "1.0.0"),
            ("mona.exact", Some("4.0.0"), "4.0.0"),
            ("mona.half", None, "1.0.0"),
            ("mona.closed", None, "1.0.0"),
        ] {
            let d = dep(&result, name);
            assert_eq!(d.version_literal.as_deref(), literal, "{name}");
            let range = d.version_range.unwrap();
            let line = lines[range.start.line as usize];
            assert_eq!(
                line.get(range.start.character as usize..range.end.character as usize),
                Some(slice),
                "{name}"
            );
        }
        let id_range = dep(&result, "mona.from").name_range;
        assert_eq!(
            lines[id_range.start.line as usize]
                .get(id_range.start.character as usize..id_range.end.character as usize),
            Some("mona.from")
        );
    }

    #[test]
    fn test_registry_id_invalid_or_unsupported_is_skipped() {
        for id_call in [
            r#".package(id: "noscope", from: "1.0.0")"#,
            r#".package(id: ".name", from: "1.0.0")"#,
            r#".package(id: "sc--ope.n", from: "1.0.0")"#,
            r#".package(id: "-a.b", from: "1.0.0")"#,
            r#".package(id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.n", from: "1.0.0")"#,
            r#".package(id: "mona.x", branch: "main")"#,
            r#".package(id: "mona.x", .branch("main"))"#,
            r#".package(name: "N", id: "mona.x", from: "1.0.0")"#,
            r#".package(name: "N", id: "mona.x", from: "1.0.0", traits: ["X"])"#,
        ] {
            let result = parse_package_swift(id_call, &test_uri());
            assert!(result.dependencies.is_empty(), "{id_call}");
        }
    }

    /// Case variants stay separate entries as written; they canonicalize only when resolved.
    #[test]
    fn test_registry_id_case_variants_are_distinct_dependencies() {
        let content = r#"
        .package(id: "mona.x", from: "1.0.0"),
        .package(id: "Mona.X", from: "1.0.0"),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 2);
    }

    #[test]
    fn test_registry_id_does_not_swallow_neighbours() {
        let content = r#"
        .package(id: "bad", from: "1.0.0"),
        .package(url: "https://github.com/a/ok", from: "2.0.0"),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name.as_str(), "a/ok");
    }

    #[test]
    fn test_traits_with_trailing_comma_and_labelled_forms() {
        let content = r#"
        .package(url: "https://github.com/a/one", from: "1.0.0", traits: ["X"],),
        .package(url: "https://github.com/a/two", branch: "main", traits: ["X"]),
        .package(url: "https://github.com/a/three", .upToNextMajor(from: "3.0.0"), traits: ["X"],),
        .package(name: "Legacy", path: "../Legacy", traits: ["X"],),
"#;
        let result = parse_package_swift(content, &test_uri());
        assert_eq!(result.dependencies.len(), 4);
        assert_eq!(
            dep(&result, "a/one").version_literal.as_deref(),
            Some("1.0.0")
        );
        assert_eq!(
            dep(&result, "a/three").version_literal.as_deref(),
            Some("3.0.0")
        );
    }

    #[test]
    fn test_path_flood_parses_in_bounded_time() {
        let result = deps_core::test_util::scaling::assert_scaling(
            "path flood",
            deps_core::test_util::scaling::ExpectedGrowth::Linear,
            200_000,
            |count| ".package(path: \"p\"),\n".repeat(count),
            |content| parse_package_swift(content, &test_uri()),
        );
        assert_eq!(
            result.dependencies.len(),
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        );
        assert!(result.dependency_truncation.is_some());
    }

    #[test]
    fn test_overlapping_forms_flood_on_one_line_is_linear() {
        let unit = r#".package(url: "https://github.com/a/b.git", from: "1.0.0") .package(url: "https://github.com/a/b.git", .upToNextMajor(from: "1.0.0")) "#;
        let result = deps_core::test_util::scaling::assert_scaling(
            "overlapping forms flood",
            deps_core::test_util::scaling::ExpectedGrowth::Linear,
            50_000,
            |repeats| unit.repeat(repeats),
            |content| parse_package_swift(content, &test_uri()),
        );
        assert_eq!(
            result.dependencies.len(),
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        );
    }

    #[test]
    fn test_multibyte_prefix_keeps_utf16_columns() {
        let line = r#"let s = "é😀"; .package(url: "https://github.com/a/b.git", from: "1.0.0")"#;
        let result = parse_package_swift(line, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let byte = line.find("1.0.0").unwrap();
        let expected = u32::try_from(line.get(..byte).unwrap().encode_utf16().count()).unwrap();
        assert_eq!(
            result.dependencies[0]
                .version_range
                .unwrap()
                .start
                .character,
            expected
        );
    }

    #[test]
    fn test_invalid_registry_id_is_reported() {
        let result = parse_package_swift(
            r#".package(id: "noscope", from: "1.0.0")"#,
            &deps_core::test_util::test_uri("/p/Package.swift"),
        );

        assert!(result.dependencies.is_empty());
        let invalid = deps_core::ParseResult::invalid_declarations(&result);
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0].key, "noscope");
    }

    #[test]
    fn test_interpolated_registry_id_is_not_invalid() {
        let result = parse_package_swift(
            r#".package(id: "\(scope).net", from: "1.0.0")"#,
            &deps_core::test_util::test_uri("/p/Package.swift"),
        );

        assert!(deps_core::ParseResult::invalid_declarations(&result).is_empty());
    }
}
