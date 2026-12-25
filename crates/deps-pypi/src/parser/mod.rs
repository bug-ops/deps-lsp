//! Python dependency manifest parsing.
//!
//! Two manifest shapes share the [`PypiParser`] type and its `parse_result`
//! representation:
//! - `pyproject.rs`: TOML-based manifests (PEP 621, PEP 735, Poetry, PEP
//!   517/518 build-system requires).
//! - `requirements.rs`: line-oriented `requirements.txt`/`constraints.txt`
//!   files (pip's requirements file format).
//!
//! Both paths funnel every PEP 508 requirement string through the shared
//! `PypiParser::parse_pep508_requirement` below (private — an implementation
//! detail, not part of the public API), so hover, diagnostics, markers and
//! extras render identically regardless of which manifest shape produced the
//! dependency.

use crate::error::{PypiError, Result};
use crate::types::{PypiDependency, PypiDependencySection, PypiDependencySource, SpecifierSpacing};
use deps_core::lsp_helpers::LineOffsetTable;
use deps_core::operator_routing::pip_files::Segment;
use deps_core::position::{Position, Range};
use pep508_rs::{MarkerTree, Requirement, VersionOrUrl};
use std::str::FromStr;
use url::Url;

pub mod pipfile;
pub mod pyproject;
pub mod requirements;

pub(crate) use pyproject::uv_index_declarations;

/// Maps byte offsets of a requirement string back to the document. The string is not
/// contiguous there when `requirements.txt` joins `\`-continued lines.
#[derive(Clone, Copy)]
struct SourceMap<'a> {
    segments: &'a [Segment],
    base: usize,
}

impl<'a> SourceMap<'a> {
    const fn new(segments: &'a [Segment]) -> Self {
        Self { segments, base: 0 }
    }

    /// The map of the requirement string's suffix starting at `offset`.
    const fn shifted(self, offset: usize) -> Self {
        Self {
            segments: self.segments,
            base: self.base + offset,
        }
    }

    fn offset(self, logical: usize) -> usize {
        let at = self.base + logical;
        let index = self.segments.partition_point(|s| s.logical <= at);
        index
            .checked_sub(1)
            .and_then(|i| self.segments.get(i))
            .map_or(at, |s| s.physical + (at - s.logical))
    }

    /// The document range of `start..end`; `end` stays on the line of the last byte.
    fn range(self, content: &str, line_table: &LineOffsetTable, start: usize, end: usize) -> Range {
        let from = self.offset(start);
        let to = if end > start {
            self.offset(end - 1) + 1
        } else {
            from
        };
        deps_core::lsp_helpers::byte_span_to_range(content, line_table, from, to)
    }
}

/// Marker expressions longer than this are not handed to `pep508_rs`'s
/// recursive-descent parser, which has no depth limit and can overflow the
/// stack on deeply nested expressions (verified: ~5000 nested parens, ~10 KiB,
/// aborts the process; ~4000 survives). Text over the cap falls back to its
/// raw, unnormalized form (see [`bounded_marker_fallback`]) rather than
/// being parsed.
const MAX_MARKER_LEN: usize = 2048;

/// Requirement strings (name + extras + version specifier, excluding the
/// marker section) longer than this are rejected outright rather than handed
/// to `pep508_rs`'s extras-list parser, which runs in O(n²) on the extras
/// list (verified: `pkg[a,a,a,...]` with ~256 KiB of repeated single-char
/// extras takes ~400ms to parse; the cost grows quadratically with input
/// length). Real-world requirement lines are well under 200 bytes, so this
/// cap leaves ample headroom while bounding worst-case parse time for a
/// single requirement to well under a millisecond.
const MAX_REQUIREMENT_LEN: usize = 4096;

/// Generous bound on PEP 508 marker parenthesis nesting depth.
///
/// `pep508_rs`'s recursive-descent marker parser recurses once per nesting
/// level with no depth limit, so a marker can overflow the stack from
/// nesting alone while staying well under [`MAX_MARKER_LEN`] — a marker can
/// pack roughly one `(`/`)` pair per 2 bytes (verified: 1016 levels in 2047
/// bytes aborts the process on a 256 KiB stack). Real-world markers rarely
/// nest more than 2-3 levels, so this cap leaves ample headroom.
const MAX_MARKER_DEPTH: u32 = 32;

/// PEP 508 marker environment variable names (`marker.rs`'s `env_var`
/// production), plus `extra`. A genuine marker expression is built around
/// one of these; text that lacks all of them is not a marker at all — e.g.
/// leftover extras/version syntax that ended up past a `;` by accident.
const MARKER_VARIABLE_NAMES: &[&str] = &[
    "python_version",
    "python_full_version",
    "os_name",
    "sys_platform",
    "platform_release",
    "platform_system",
    "platform_version",
    "platform_machine",
    "platform_python_implementation",
    "implementation_name",
    "implementation_version",
    "extra",
];

/// Independent, generous ceiling on marker text retained by the raw-marker
/// fallback below (triggered when text is too long or too deeply nested for
/// `pep508_rs`'s parser). Kept well above [`MAX_MARKER_LEN`] so
/// legitimate-if-verbose marker chains that only barely miss the parser's
/// cap are still retained, while still bounding what a crafted
/// marker-shaped payload can push into a dependency's `markers` field and,
/// from there, hover.
const MAX_FALLBACK_MARKER_LEN: usize = MAX_MARKER_LEN * 4;

/// One lexical unit of a candidate marker expression, as classified by
/// [`tokenize_marker`] and consumed by [`validate_marker_grammar`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum MarkerToken {
    /// `(`, opening a grouped sub-expression.
    LParen,
    /// `)`, closing a grouped sub-expression.
    RParen,
    /// The `and` boolean connective.
    And,
    /// The `or` boolean connective.
    Or,
    /// A comparison operator: `==`, `!=`, `<=`, `>=`, `~=`, `<`, `>`.
    CmpOp,
    /// The `in` keyword (also the second half of a `not in` operator).
    In,
    /// The `not` keyword, valid only as the first half of `not in`.
    Not,
    /// A recognized marker variable name (an operand).
    Var,
    /// A quoted string literal (an operand).
    Str,
}

/// Tokenizes `text` for [`looks_like_marker`], or returns `None` if any byte
/// or word doesn't fit one of PEP 508's marker-expression lexical classes.
///
/// Quote-matching mirrors `pep508_rs`'s tokenizer: a quote opens on an
/// unquoted `'`/`"` and closes on the next occurrence of that same byte, with
/// no escape handling — so quoted content, including non-ASCII bytes, is
/// opaque to this scanner.
// Every `bytes[i]` below is preceded by an `i < bytes.len()` bounds check (loop condition
// or `if` guard); single-pass byte scanner. `start`/`i` slice bounds are ASCII-byte offsets
// from that same scan, so they are always char boundaries.
fn tokenize_marker(text: &str) -> Option<Vec<MarkerToken>> {
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut tokens: Vec<MarkerToken> = Vec::new();

    while let Some(&byte) = bytes.get(i) {
        match byte {
            b' ' | b'\t' => i += 1,
            b'(' => {
                tokens.push(MarkerToken::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(MarkerToken::RParen);
                i += 1;
            }
            quote @ (b'\'' | b'"') => {
                i += 1;
                while bytes.get(i).is_some_and(|&b| b != quote) {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                i += 1;
                tokens.push(MarkerToken::Str);
            }
            b'=' | b'!' | b'<' | b'>' | b'~' => {
                let start = i;
                while matches!(bytes.get(i), Some(b'=' | b'!' | b'<' | b'>' | b'~')) {
                    i += 1;
                }
                #[expect(
                    clippy::string_slice,
                    reason = "the run between `start` and `i` is ASCII"
                )]
                let operator = &text[start..i];
                if !matches!(operator, "==" | "!=" | "<=" | ">=" | "~=" | "<" | ">") {
                    return None;
                }
                tokens.push(MarkerToken::CmpOp);
            }
            b if b.is_ascii_alphanumeric() || b == b'_' => {
                let start = i;
                while bytes
                    .get(i)
                    .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    i += 1;
                }
                #[expect(
                    clippy::string_slice,
                    reason = "`i` is below `len` and the sliced runs are ASCII"
                )]
                let word = &text[start..i];
                tokens.push(if MARKER_VARIABLE_NAMES.contains(&word) {
                    MarkerToken::Var
                } else {
                    match word {
                        "and" => MarkerToken::And,
                        "or" => MarkerToken::Or,
                        "not" => MarkerToken::Not,
                        "in" => MarkerToken::In,
                        _ => return None,
                    }
                });
            }
            _ => return None,
        }
    }

    Some(tokens)
}

/// One step in the bounded grammar walk performed by [`validate_marker_grammar`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClauseState {
    /// Expecting the start of a new atom: `(` or an operand.
    ExpectAtom,
    /// Consumed a clause's first operand; expecting its comparison operator.
    ExpectOperator,
    /// Consumed `not`; the only valid continuation is `in`.
    ExpectIn,
    /// Consumed a clause's operator; expecting its second operand.
    ExpectSecondOperand,
    /// Just completed a full atom (clause or parenthesized group); expecting
    /// `and`, `or`, `)`, or end of input.
    AfterAtom,
}

/// Validates that `tokens` decomposes as a PEP 508 `marker_expr`:
///
/// ```text
/// marker_expr    := marker_and ('or' marker_and)*
/// marker_and     := marker_atom ('and' marker_atom)*
/// marker_atom    := '(' marker_expr ')' | marker_clause
/// marker_clause  := operand comparison_op operand
/// operand        := marker_variable | quoted_string
/// comparison_op  := '==' | '!=' | '<=' | '>=' | '<' | '>' | '~=' | 'in' | 'not' 'in'
/// ```
///
/// Each `marker_clause` consumes exactly one `operand op operand` triple, so
/// an operand can never be shared between two clauses — this is what rejects
/// chained comparisons like `a == b == c` or `a in b in c`, which PEP 508's
/// grammar has no production for (`pep508_rs` itself rejects them).
///
/// This walks the token stream once, left to right, tracking only the
/// current [`ClauseState`] and a paren-nesting counter — no recursion and no
/// per-level state stack, so nesting depth is unbounded (needed: a genuine
/// marker can nest hundreds of levels within [`MAX_FALLBACK_MARKER_LEN`] and
/// must still validate, since parenthesis-nesting depth is already handled
/// separately by routing such text away from `pep508_rs`'s own unbounded
/// recursive-descent parser — see [`MAX_MARKER_DEPTH`], [`marker_too_deep`]).
/// A closing `)` always returns the *enclosing* level to `AfterAtom`
/// regardless of depth, since a parenthesized group is itself a complete atom
/// to whatever follows it — no per-level bookkeeping beyond the depth count
/// is needed to know that.
fn validate_marker_grammar(tokens: &[MarkerToken]) -> bool {
    let mut state = ClauseState::ExpectAtom;
    let mut depth: usize = 0;

    for &tok in tokens {
        state = match (state, tok) {
            (ClauseState::ExpectAtom, MarkerToken::LParen) => {
                depth += 1;
                ClauseState::ExpectAtom
            }
            (ClauseState::ExpectAtom, MarkerToken::Var | MarkerToken::Str) => {
                ClauseState::ExpectOperator
            }
            (ClauseState::ExpectOperator, MarkerToken::CmpOp | MarkerToken::In) => {
                ClauseState::ExpectSecondOperand
            }
            (ClauseState::ExpectOperator, MarkerToken::Not) => ClauseState::ExpectIn,
            (ClauseState::ExpectIn, MarkerToken::In) => ClauseState::ExpectSecondOperand,
            (ClauseState::ExpectSecondOperand, MarkerToken::Var | MarkerToken::Str) => {
                ClauseState::AfterAtom
            }
            (ClauseState::AfterAtom, MarkerToken::And | MarkerToken::Or) => ClauseState::ExpectAtom,
            (ClauseState::AfterAtom, MarkerToken::RParen) if depth > 0 => {
                depth -= 1;
                ClauseState::AfterAtom
            }
            _ => return false,
        };
    }

    state == ClauseState::AfterAtom && depth == 0
}

/// Returns `true` if `text` tokenizes and parses cleanly as a PEP 508
/// `marker_expr` (see [`validate_marker_grammar`] for the grammar).
///
/// This is enough to reject the length/depth-bypass fallback's actual threat
/// model: arbitrary attacker-controlled bytes with no marker structure at
/// all — e.g. PEP 508 extras/version syntax that ends up past a `;` by
/// accident (#261), a marker keyword padded with unrelated filler, bare
/// repetition of recognized marker-variable tokens with no operator between
/// them, or operand-sharing chained comparisons (`a == b == c`, `a in b in
/// c`) that a per-operand adjacency check cannot distinguish from a real
/// clause. Genuine, if oversized or deeply-nested, marker expressions still
/// tokenize and parse cleanly and are preserved verbatim.
fn looks_like_marker(text: &str) -> bool {
    tokenize_marker(text).is_some_and(|tokens| validate_marker_grammar(&tokens))
}

/// Bounds raw marker text before it is stored verbatim on a dependency's
/// `markers` field (and, from there, rendered into hover), for text that
/// bypassed `pep508_rs`'s parser entirely because it was too long or too
/// deeply nested (see [`marker_too_deep`], [`MAX_MARKER_LEN`]).
///
/// Text that isn't plausibly a marker expression ([`looks_like_marker`]) or
/// that exceeds [`MAX_FALLBACK_MARKER_LEN`] is dropped rather than
/// retained.
fn bounded_marker_fallback(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_FALLBACK_MARKER_LEN || !looks_like_marker(raw) {
        return None;
    }
    Some(raw.to_string())
}

/// Returns `true` if `marker` nests parentheses deeper than [`MAX_MARKER_DEPTH`].
///
/// Tracks quoted-string state the same way `pep508_rs`'s tokenizer does
/// (`marker/parse.rs`: a quote opens on an unquoted `'`/`"` and closes on the
/// next occurrence of that same character, with no escape handling) so that
/// `(`/`)` bytes inside a quoted marker value — e.g. `extra == ')'` — are not
/// mistaken for real nesting. A scanner that counted paren bytes unconditionally
/// could be tricked into undercounting depth by parentheses hidden in quoted
/// values while the real recursive-descent parser, which treats quoted content
/// as opaque, keeps recursing.
fn marker_too_deep(marker: &str) -> bool {
    let mut depth: u32 = 0;
    let mut quote: Option<u8> = None;
    for b in marker.bytes() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' => {
                depth += 1;
                if depth > MAX_MARKER_DEPTH {
                    return true;
                }
            }
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Redacts, then truncates, `s` to a safe-to-log prefix, so a warn!/debug!
/// call site can never (a) leak a credential embedded in an unparseable PEP
/// 508 direct-reference URL (`pkg @ https://user:token@host/...`, or a
/// query-string token), or (b) turn into a multi-megabyte synchronous write
/// to the (by default, unbuffered, stderr-backed) log sink — exactly the
/// size range [`MAX_REQUIREMENT_LEN`] exists to reject, up to the ~10 MB
/// overall file cap. Falls back to `s` unchanged when redaction was a no-op
/// and it's already short enough.
///
/// A thin wrapper around [`deps_core::net_policy::redact_parse_error_for_log`]: the
/// redact-then-truncate-with-original-length-annotation algorithm was independently
/// implemented here and in `deps-core` for #1228 and #1240 respectively (CLAUDE.md's
/// cross-ecosystem rule names this exact shape of duplication as a bug class), so this crate
/// now delegates rather than keeping a second copy. `s` here is a dependency/requirement
/// string, TOML key, or marker fragment — not a URL — see that function's own doc for why
/// redaction goes through [`deps_core::net_policy::redact_declaration_key`] rather than the
/// more aggressive [`deps_core::net_policy::url_for_tracing`] directly (#1228, critic round 4):
/// `url_for_tracing`'s fallback scans mistake an ordinary `word:word` shape (`"docs:build"`, a
/// group name; `` "duplicate key: `name`" ``, a TOML parse error) for a credential and erase it.
pub(crate) fn truncate_for_log(s: &str) -> std::borrow::Cow<'_, str> {
    deps_core::net_policy::redact_parse_error_for_log(s)
}

// An error's own Display/message is classified via `crate::error::pep508_error_kind_str`
// instead of redacted as text — see that function's doc for why (#1228).

/// Extracts the leading PEP 508 name token from `s` (the part before any `[extras]`,
/// version specifier, or whitespace) — `s` is not assumed to be trimmed. Always returns
/// some prefix of `s`, possibly empty.
fn pep508_leading_name(s: &str) -> &str {
    let s = s.trim_start();
    let is_name_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    let end = s.find(|c: char| !is_name_char(c)).unwrap_or(s.len());
    // `find` returns either a valid char-boundary byte index into `s` or `s.len()`.
    #[expect(clippy::string_slice, reason = "`end` is a `find` result or `len`")]
    let name = &s[..end];
    name
}

/// Whether `name` matches PEP 508's package-name grammar
/// (`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`) — starts and ends with an ASCII
/// alphanumeric, with any run of `.`/`_`/`-` allowed in between.
///
/// Used to pre-validate before handing a requirement to
/// `pep508_rs::Requirement::from_str`: see the `#673` comment at its call site for why.
fn looks_like_valid_pep508_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let is_name_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    bytes.iter().all(|&b| is_name_byte(b))
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
}

/// The key a notice names an unparsable requirement string by: its package-name token, which
/// cannot carry a URL credential, or the whole string when it has none.
fn invalid_requirement_key(requirement: &str) -> &str {
    match pep508_leading_name(requirement) {
        "" => requirement,
        name => name,
    }
}

const fn invalid_requirement_reason(error: &PypiError) -> deps_core::InvalidDeclarationReason {
    use deps_core::InvalidDeclarationReason::{MalformedCoordinate, UnsupportedValue};
    match error {
        PypiError::InvalidDependencySpec { .. } => MalformedCoordinate,
        PypiError::UnsupportedFormat { .. }
        | PypiError::RequirementTooLong { .. }
        | PypiError::TomlParseError { .. } => UnsupportedValue,
    }
}

/// A `-r`/`-c` reference to another requirements/constraints file.
///
/// Surfaced as a `textDocument/documentLink` so it can be ctrl/cmd-clicked
/// open. Only produced by [`PypiParser::parse_requirements`] —
/// `pyproject.toml` has no equivalent file-to-file reference.
///
/// Output-only: constructed internally by `parser::requirements`, never by external code —
/// no constructor is provided.
#[non_exhaustive]
#[derive(Clone, deps_core::redact_debug::RedactingDebug)]
pub struct RequirementRef {
    /// Source range of the referenced path text on the option line.
    #[raw]
    pub range: Range,
    /// The target as written in the file (e.g. `"constraints.txt"`), not yet
    /// resolved to an absolute URI — resolution happens against the
    /// containing document's URI in `PypiEcosystem`'s
    /// [`TypedEcosystem::document_links`](deps_core::TypedEcosystem::document_links) override.
    #[redact(key)]
    pub target: String,
}

/// Parse result containing all dependencies from a Python dependency manifest.
///
/// Stores dependencies and optional workspace information for LSP operations.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ParseResult {
    /// All dependencies found in the manifest
    pub dependencies: Vec<PypiDependency>,
    /// Workspace root path (None for Python - no workspace concept like Cargo)
    pub workspace_root: Option<std::path::PathBuf>,
    /// URI of the parsed file
    pub uri: Url,
    /// `-r`/`-c` file references found in a requirements file (always empty
    /// for `pyproject.toml`).
    pub document_links: Vec<RequirementRef>,
    /// Every private-index chain this file's `--index-url`/`--extra-index-url`/Poetry-source/
    /// uv-index declarations imply (spec FR-002/003/005/007/013), ready for
    /// `PypiRegistry::register_alternate` — the only point where this per-document
    /// resolution and the long-lived, shared `PypiRegistry` router meet (see
    /// `PypiEcosystem::parse`). Empty for a file with no such declaration (US-004).
    pub resolved_chains: Vec<crate::config::ResolvedChain>,
    /// Dependency lines whose `--index-url`/Poetry `source =`/uv `index =` resolution was
    /// blocked by the current `registries.workspace_registries` policy (#925, mirrors
    /// `deps_cargo::parser::CargoParseResult::blocked_registries`), where the declaration key
    /// (from [`crate::config::PypiIndexConfig::blocked_class_for`]) distinguishes a blocked
    /// primary from a blocked named source or uv tail hop even when they share the same raw
    /// value. Surfaced by [`deps_core::lsp_helpers::generate_diagnostics_from_cache`] via
    /// [`Self::blocked_registries`]'s trait override as an informational diagnostic, so the
    /// block never degrades silently.
    pub blocked_registries: Vec<deps_core::BlockedRegistryOccurrence>,
    /// Dependency lines whose `--index-url`/Poetry `source =`/uv `index =` resolution was
    /// rejected for a reason other than a policy-blocked host (#1438) — an invalid URL,
    /// non-https, or userinfo-carrying entry, keyed by the same declaration-key convention as
    /// [`Self::blocked_registries`]. Surfaced by
    /// [`deps_core::lsp_helpers::generate_diagnostics_from_cache`] via
    /// [`Self::rejected_registries`]'s trait override as a diagnostic.
    pub rejected_registries: Vec<deps_core::RejectedRegistryOccurrence>,
    /// `Some((kept, total))` once the manifest declared more dependencies than
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT` (#796), read by
    /// [`deps_core::ParseResult::dependency_truncation`]'s override below.
    pub dependency_truncation: Option<deps_core::DependencyTruncation>,
    /// Requirements the parser could not turn into a dependency (#2181) and wrong-typed
    /// dependency sections (#2204), read by
    /// [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
    /// Files beyond the manifest that decided where its dependencies come from, set only when
    /// an operator index applies (#2644).
    pub(crate) dynamic_watches: Vec<deps_core::ecosystem::DynamicWatch>,
    /// What may name an index and was not read while a package was looked up without an
    /// operator setting, read by [`deps_core::ParseResult::unread_index_sources`].
    pub(crate) unread_index_sources: Vec<deps_core::operator_routing::UnreadSource>,
}

deps_core::impl_parse_result!(
    ParseResult,
    PypiDependency {
        dependencies: dependencies,
        uri: uri,
        workspace_root: workspace_root,
        dependency_truncation: dependency_truncation,
        blocked_registries: blocked_registries,
        rejected_registries: rejected_registries,
        invalid_declarations: invalid_declarations,
        dynamic_watched_paths: dynamic_watches,
        unread_index_sources: unread_index_sources,
    }
);

/// Parser for Python dependency manifests.
///
/// Supports `pyproject.toml` (PEP 621, PEP 735, Poetry, PEP 517/518) via
/// [`PypiParser::parse_content`] and `requirements.txt`/`constraints.txt`
/// (pip's requirements file format) via
/// [`PypiParser::parse_requirements`].
///
/// # Examples
///
/// ```no_run
/// use deps_pypi::parser::PypiParser;
/// use url::Url;
///
/// let content = r#"
/// [project]
/// dependencies = ["requests>=2.28.0", "flask[async]>=3.0"]
/// "#;
///
/// let parser = PypiParser::new();
/// let uri = Url::from_file_path("/test/pyproject.toml").unwrap();
/// let result = parser.parse_content(content, &uri).unwrap();
/// assert_eq!(result.dependencies.len(), 2);
/// ```
pub struct PypiParser;

impl PypiParser {
    /// Create a new PyPI parser.
    pub const fn new() -> Self {
        Self
    }

    /// Parse a PEP 508 requirement string, shared by every manifest shape.
    ///
    /// Example: `requests[security,socks]>=2.28.0,<3.0; python_version>='3.8'`
    ///
    /// `source_map` places the requirement string in the document; every range is derived
    /// from it.
    // Every slice of `requirement_str` below is bounded by `semicolon_idx`/`idx`/`version_end`
    // (from `.find(';')`, an ASCII byte) or `requirement_str.len()`, so all bounds are always
    // char boundaries.
    #[expect(
        clippy::too_many_lines,
        reason = "one marker, extras, url and version decision chain sharing spans"
    )]
    fn parse_pep508_requirement(
        &self,
        requirement_str: &str,
        source_map: Option<SourceMap<'_>>,
        content: &str,
        line_table: &LineOffsetTable,
    ) -> Result<PypiDependency> {
        // `;` never appears inside a version/extras clause, so the first
        // occurrence unambiguously anchors the marker section (direct-reference
        // URLs containing `;` are a known, documented edge case - see #<follow-up>).
        let semicolon_idx = requirement_str.find(';');

        // The name/extras/version portion — excluding the marker section —
        // over the cap is rejected outright rather than handed to
        // `pep508_rs`, whose extras-list parser runs in O(n²) on the extras
        // list — an attacker-controlled `pkg[a,a,a,...]` list can otherwise
        // block a tokio worker for minutes. Measured against this portion
        // only (not the whole `requirement_str`) so an oversized *marker*
        // still takes the `MAX_MARKER_LEN` graceful-degradation path below
        // instead of being rejected here too. Unlike that marker guard,
        // there's no cheap subset to fall back to for extras: the quadratic
        // cost lives in the name/extras/version portion itself, so the whole
        // dependency is skipped instead.
        let pre_marker_len = semicolon_idx.unwrap_or(requirement_str.len());
        if pre_marker_len > MAX_REQUIREMENT_LEN {
            tracing::warn!(
                "Requirement string exceeds the {MAX_REQUIREMENT_LEN}-byte length cap ({} bytes), skipping: {}",
                pre_marker_len,
                truncate_for_log(requirement_str)
            );
            return Err(PypiError::RequirementTooLong {
                len: pre_marker_len,
                max: MAX_REQUIREMENT_LEN,
            });
        }

        // Pathologically long or deeply nested marker expressions can overflow
        // the stack in `pep508_rs`'s unbounded recursive-descent parser. Parse
        // only the name/version/extras portion and skip marker normalization
        // instead of handing the oversized/deeply-nested marker text to the
        // parser.
        let marker_too_complex = semicolon_idx.is_some_and(|idx| {
            #[expect(clippy::string_slice, reason = "`idx` and `version_end` are ASCII delimiter offsets into `requirement_str`")]
            let marker_text = &requirement_str[idx..];
            marker_text.len() > MAX_MARKER_LEN || marker_too_deep(marker_text)
        });
        // Structurally tie the slice to the `Some` case rather than relying on
        // `marker_too_complex` (a separately-computed bool) to imply `semicolon_idx.is_some()`
        // — see #673: avoids an `.unwrap()` whose safety depended on reading two lines apart.
        // `idx` is a valid byte index into `requirement_str` (from `.find(';')` above).
        let parse_str = match (marker_too_complex, semicolon_idx) {
            #[expect(
                clippy::string_slice,
                reason = "`idx` and `version_end` are ASCII delimiter offsets into `requirement_str`"
            )]
            (true, Some(idx)) => &requirement_str[..idx],
            _ => requirement_str,
        };

        // #673 S4: fuzzing found `pep508_rs` 0.9.2 itself panics (rather than returning its
        // own `Err`) on certain malformed-but-tokenizable package names — e.g. a name
        // ending in `-`, such as `"D-"` — via an internal `PackageName` re-validation
        // `.expect()` (`pep508_rs::lib.rs:477`). Upstream is unmaintained, so the guard
        // and `catch_unwind` below are permanent (#703).
        // Pre-validating the leading name token against PEP 508's own grammar rejects those
        // cleanly before ever reaching `pep508_rs`'s tokenizer, so a document with N
        // malformed names costs N cheap regex-shaped checks rather than N panic-unwind-log
        // cycles on the didOpen/didChange path. `catch_unwind` below stays as a last-resort
        // backstop for whatever this pre-check doesn't anticipate.
        if !looks_like_valid_pep508_name(pep508_leading_name(parse_str)) {
            tracing::warn!(
                "PEP 508 requirement's leading name token is not a valid package name, rejecting: {}",
                truncate_for_log(parse_str)
            );
            return Err(PypiError::unsupported_format(
                "PEP 508 requirement's name does not match the PEP 508 package-name grammar",
            ));
        }

        let requirement = match std::panic::catch_unwind(|| Requirement::from_str(parse_str)) {
            Ok(Ok(requirement)) => requirement,
            Ok(Err(e)) => {
                return Err(PypiError::InvalidDependencySpec {
                    source: crate::error::Pep508ParseError::new(e),
                });
            }
            Err(_) => {
                tracing::warn!(
                    "pep508_rs panicked parsing a PEP 508 requirement, rejecting: {}",
                    truncate_for_log(parse_str)
                );
                return Err(PypiError::unsupported_format(
                    "PEP 508 requirement parser panicked",
                ));
            }
        };

        let name = requirement.name.to_string();
        let name_range =
            source_map.map_or_default(|map| map.range(content, line_table, 0, name.len()));

        // Version/extras text never extends past the marker section.
        let version_end = semicolon_idx.unwrap_or(requirement_str.len());

        let mut spacing = SpecifierSpacing::default();
        let (version_req, version_range, source) = match requirement.version_or_url {
            Some(VersionOrUrl::VersionSpecifier(specs)) => {
                let version_str = specs.to_string();
                // Derive `start_offset` by scanning the *raw* requirement text
                // for the first specifier character at bracket-depth 0, rather
                // than computing it from the pep508-normalized name and
                // rejoined extras — those diverge from source spacing/casing
                // (spaced extras `flask [async] >= 3.0`, a normalized name
                // like `my-pkg` for source `my__pkg`), which would otherwise
                // point `version_range` at the wrong bytes.
                let mut depth = 0usize;
                #[expect(
                    clippy::string_slice,
                    reason = "`idx` and `version_end` are ASCII delimiter offsets into `requirement_str`"
                )]
                let derived = requirement_str[..version_end]
                    .char_indices()
                    .find_map(|(i, c)| match c {
                        '[' => {
                            depth += 1;
                            None
                        }
                        ']' => {
                            depth = depth.saturating_sub(1);
                            None
                        }
                        '=' | '<' | '>' | '!' | '~' if depth == 0 => Some(i),
                        _ => None,
                    });
                let start_offset = derived.unwrap_or_else(|| {
                    let extras_str_len = if requirement.extras.is_empty() {
                        0
                    } else {
                        let extras_joined = requirement
                            .extras
                            .iter()
                            .map(std::string::ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        extras_joined.len() + 2 // +2 for [ and ]
                    };
                    name.len() + extras_str_len
                });

                // Bounded at the marker section so the range never overlaps markers_range,
                // and short of trailing whitespace and a closing parenthesis so a rewrite
                // keeps both. pep508 normalizes specifiers, so the original length must be
                // measured on the source text.
                #[expect(
                    clippy::string_slice,
                    reason = "`idx` and `version_end` are ASCII delimiter offsets into `requirement_str`"
                )]
                let (head, tail) = (
                    &requirement_str[..start_offset],
                    requirement_str[start_offset..version_end].trim_end(),
                );
                let specifier = if head.contains('(') {
                    tail.strip_suffix(')').unwrap_or(tail).trim_end()
                } else {
                    tail
                };
                spacing = SpecifierSpacing::of(specifier);

                let version_range = source_map.map(|map| {
                    map.range(
                        content,
                        line_table,
                        start_offset,
                        start_offset + specifier.len(),
                    )
                });
                (
                    Some(version_str),
                    version_range,
                    PypiDependencySource::Registry,
                )
            }
            Some(VersionOrUrl::Url(url)) => {
                let url_str = url.to_string();
                if url_str.starts_with("git+") {
                    (
                        None,
                        None,
                        PypiDependencySource::Git {
                            url: url_str,
                            rev: None,
                        },
                    )
                } else if url_str.ends_with(".whl") || url_str.ends_with(".tar.gz") {
                    (None, None, PypiDependencySource::Url { url: url_str })
                } else {
                    (None, None, PypiDependencySource::Registry)
                }
            }
            None => (None, None, PypiDependencySource::Registry),
        };

        let extras: Vec<String> = requirement
            .extras
            .into_iter()
            .map(|e| e.to_string())
            .collect();

        let markers = if let (true, Some(idx)) = (marker_too_complex, semicolon_idx) {
            // #673: structurally tied to the `Some` case rather than a separate `.unwrap()`
            // relying on `marker_too_complex` to imply `semicolon_idx.is_some()`. `idx` is a
            // valid byte index into `requirement_str` (from `.find(';')`), so `idx + 1 <=
            // requirement_str.len()`.
            #[expect(
                clippy::string_slice,
                reason = "`idx` and `version_end` are ASCII delimiter offsets into `requirement_str`"
            )]
            let raw_marker = requirement_str[idx + 1..].trim();
            if raw_marker.is_empty() {
                None
            } else {
                tracing::warn!(
                    "Marker expression for '{}' is too complex ({} bytes, over the {}-byte length cap or {}-level nesting cap), skipping normalization",
                    name,
                    raw_marker.len(),
                    MAX_MARKER_LEN,
                    MAX_MARKER_DEPTH
                );
                bounded_marker_fallback(raw_marker)
            }
        } else {
            requirement.marker.try_to_string()
        };

        // The marker text starts right after the first `;` in the original
        // requirement string; `pep508_rs` doesn't expose a source span for it.
        let markers_range = markers.as_ref().and_then(|_| {
            let idx = semicolon_idx?;
            source_map.map(|map| map.range(content, line_table, idx + 1, requirement_str.len()))
        });

        Ok(PypiDependency {
            name: name.into(),
            name_range,
            version_req: version_req.map(Into::into),
            version_range,
            extras,
            extras_range: None,
            markers,
            markers_range,
            section: PypiDependencySection::Dependencies,
            source,
            index_route: None,
            index_declaration: crate::config::IndexDeclaration::Silent,
            native_cooldown: None,
            uv_index: None,
            rewrite_restriction: None,
            spacing,
        })
    }
}

impl Default for PypiParser {
    fn default() -> Self {
        Self::new()
    }
}

/// Convert the start of a byte span to an LSP Position.
///
/// toml-span string spans exclude surrounding quotes, so the span start
/// points directly to the first character of the string content.
fn span_start(content: &str, line_table: &LineOffsetTable, span: toml_span::Span) -> Position {
    line_table.byte_offset_to_position(content, span.start)
}

/// Adapts a `toml_span::Span` to [`deps_core::lsp_helpers::byte_span_to_range`].
fn span_to_range(content: &str, line_table: &LineOffsetTable, span: toml_span::Span) -> Range {
    deps_core::lsp_helpers::byte_span_to_range(content, line_table, span.start, span.end)
}

/// Parses a raw PEP 508 marker expression and serializes it back through
/// `MarkerTree` for consistency with the PEP 621 requirement-string path,
/// which canonicalizes markers on serialization (e.g. `python_version`
/// comparisons become `python_full_version`).
///
/// Returns `None` for an empty/whitespace-only expression, or one that
/// normalizes to the trivially-true marker (which has no string form, e.g.
/// `os_name == 'a' or os_name != 'a'`) — matching the PEP 621 path, which
/// likewise yields `None` for an absent or always-true marker. If the
/// expression fails to parse, or exceeds [`MAX_MARKER_LEN`] or
/// [`MAX_MARKER_DEPTH`] and bypasses the parser entirely, it falls back to
/// [`bounded_marker_fallback`], which drops text that isn't plausibly a
/// marker expression or that exceeds [`MAX_FALLBACK_MARKER_LEN`].
fn normalize_marker_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() > MAX_MARKER_LEN || marker_too_deep(trimmed) {
        tracing::warn!(
            "Marker expression is too complex ({} bytes, over the {}-byte length cap or {}-level nesting cap), skipping normalization: '{}'",
            trimmed.len(),
            MAX_MARKER_LEN,
            MAX_MARKER_DEPTH,
            truncate_for_log(trimmed)
        );
        return bounded_marker_fallback(trimmed);
    }
    match MarkerTree::from_str(trimmed) {
        Ok(tree) => tree.try_to_string(),
        Err(e) => {
            tracing::warn!(
                "Failed to parse marker expression '{}': {}",
                truncate_for_log(trimmed),
                crate::error::pep508_error_kind_str(&e)
            );
            bounded_marker_fallback(trimmed)
        }
    }
}

#[cfg(test)]
mod pep508_name_tests {
    use super::{looks_like_valid_pep508_name, pep508_leading_name};

    #[test]
    fn leading_name_stops_at_extras_bracket() {
        assert_eq!(pep508_leading_name("requests[security]>=2.0"), "requests");
    }

    #[test]
    fn leading_name_stops_at_whitespace() {
        assert_eq!(pep508_leading_name("requests >=2.0"), "requests");
    }

    #[test]
    fn leading_name_trims_leading_whitespace() {
        assert_eq!(pep508_leading_name("  requests"), "requests");
    }

    #[test]
    fn leading_name_of_empty_string_is_empty() {
        assert_eq!(pep508_leading_name(""), "");
    }

    #[test]
    fn valid_names_accepted() {
        for name in ["requests", "a", "flask-sqlalchemy", "my.pkg_name", "A1"] {
            assert!(looks_like_valid_pep508_name(name), "{name} should be valid");
        }
    }

    #[test]
    fn name_ending_in_hyphen_rejected() {
        // #673 S4: the exact shape that panicked `pep508_rs` 0.9.2 (fuzzing).
        assert!(!looks_like_valid_pep508_name("D-"));
    }

    #[test]
    fn name_starting_or_ending_with_special_char_rejected() {
        for name in ["-pkg", "pkg-", ".pkg", "pkg.", "_pkg", "pkg_"] {
            assert!(
                !looks_like_valid_pep508_name(name),
                "{name} should be rejected"
            );
        }
    }

    #[test]
    fn empty_name_rejected() {
        assert!(!looks_like_valid_pep508_name(""));
    }
}

#[cfg(test)]
mod truncate_for_log_tests {
    use super::truncate_for_log;
    use std::assert_matches;

    /// Mirrors [`deps_core::net_policy::MAX_PARSE_ERROR_LOG_BYTES`] — the value
    /// [`truncate_for_log`] delegates to — rather than hardcoding a second `200` in this
    /// module's own fixtures that could silently drift from it.
    const MAX_LOGGED_LEN: usize = deps_core::net_policy::MAX_PARSE_ERROR_LOG_BYTES;

    #[test]
    fn short_credential_free_input_is_borrowed_unchanged() {
        // `"https://pypi.org/simple"` pins #1317's critic S1: an authority-bearing,
        // credential-free URL must still borrow — the redaction gate firing is not itself
        // proof the text changed.
        for benign in ["requests==2.31.0", "https://pypi.org/simple"] {
            assert_matches!(truncate_for_log(benign), std::borrow::Cow::Borrowed(b) if b == benign,
                "{benign:?} has no credential to redact and must be borrowed unchanged"
            );
        }
    }

    #[test]
    fn userinfo_credential_is_redacted() {
        let out = truncate_for_log("https://user:hunter2@example.com/pkg");
        assert!(!out.contains("hunter2"));
        assert!(out.contains("example.com"));
    }

    /// Regression for #1228 critic round 4 (REQUIRED FIX 1): `truncate_for_log` used to call
    /// `deps_core::net_policy::url_for_tracing` unconditionally, and that redactor's
    /// colon-credential heuristic treats *any* `word:word` shape as a credential — mangling an
    /// ordinary PEP 735 dependency-group name (`"docs:build"`), a marker fragment
    /// (`extra == "docs:build"`), or a `toml_span` duplicate-key message
    /// (`` "duplicate key: `name`" ``) into `***`, even though none of these carry a
    /// credential. Now gated behind `redact_declaration_key`'s actual credential/URL shape
    /// check, so a benign colon-bearing value survives untouched.
    #[test]
    fn benign_colon_shaped_values_survive_unredacted() {
        for benign in [
            "docs:build",
            "test:unit",
            "isabella@example.com",
            "duplicate key: `name`",
            "https://pypi.org/simple",
        ] {
            assert_matches!(truncate_for_log(benign), std::borrow::Cow::Borrowed(b) if b == benign,
                "{benign:?} has no credential shape and must survive unredacted"
            );
        }
    }

    /// Companion to `benign_colon_shaped_values_survive_unredacted`: the gate must not become a
    /// bypass — a genuine credential embedded in the same `word:word@host`-adjacent shapes must
    /// still redact.
    #[test]
    fn credential_shaped_values_still_redact_through_the_gate() {
        let out = truncate_for_log("group:https://svcacct:hunter2@internal.example/x");
        assert!(!out.contains("hunter2") && !out.contains("svcacct"));
        assert!(out.contains("internal.example"));
    }

    /// Regression for #1228 M1: the "(N bytes total)" annotation must describe the *original*
    /// attacker-controlled payload's size, not the (possibly much shorter, post-redaction)
    /// visible text — reporting the redacted length would misrepresent how large the actual
    /// input was.
    #[test]
    fn oversized_len_annotation_reports_original_not_redacted_length() {
        let credential = "user:hunter2very-long-password-padding-to-cross-the-cap@";
        let host_and_path = "example.com/".repeat(20);
        let input = format!("https://{credential}{host_and_path}");
        assert!(input.len() > MAX_LOGGED_LEN, "fixture must exceed the cap");

        let out = truncate_for_log(&input);
        assert!(!out.contains("hunter2"));
        assert!(
            out.contains(&format!("({} bytes total)", input.len())),
            "byte count must reflect the original input length: {out:?}"
        );
    }
}

#[cfg(test)]
mod pep508_parse_error_tests {
    use super::*;

    /// A validly-named requirement with a malformed marker clause — `Requirement::from_str`
    /// returns a real `Err` here (not the `#673` panic path, which only triggers on a
    /// malformed *name*), so this exercises `PypiError::InvalidDependencySpec`'s
    /// `Pep508ParseError` end to end: construction, `Display`, and `source()` forwarding.
    #[test]
    fn malformed_marker_produces_invalid_dependency_spec_with_working_error_impls() {
        let content = "requests; python_version";
        let line_table = LineOffsetTable::new(content);
        let err = PypiParser
            .parse_pep508_requirement(content, None, content, &line_table)
            .expect_err("a marker with no operator/value must fail to parse");

        let PypiError::InvalidDependencySpec { source } = err else {
            panic!("expected InvalidDependencySpec, got {err:?}");
        };

        // Display is now hardened at the type level (#1228 critic round 4) — it forwards to
        // `Pep508ParseError::kind_str`'s fixed category, not the wrapped `pep508_rs` error's own
        // message, so this only asserts it's non-empty, not that it echoes the parser's text.
        assert!(!source.to_string().is_empty());
        // The underlying `pep508_rs::Pep508Error` is a leaf parse error with no further
        // `source()` chain of its own — asserting `None` here would break if `pep508_rs`
        // ever changes that, which is exactly the regression this test exists to catch.
        assert!(std::error::Error::source(&source).is_none());
    }

    /// Regression for #1228 critic round 4 (REQUIRED FIX 2): a future call site that displays
    /// a `Pep508ParseError` directly (`{}`, `.to_string()`, or `{:?}`) — bypassing
    /// `PypiError::reason_for_log`/`Pep508ParseError::kind_str` entirely — must still never leak
    /// the wrapped `pep508_rs` error's raw input, since neither is guaranteed to be called.
    #[test]
    fn pep508_parse_error_display_and_debug_never_echo_credential_in_input() {
        let content = "mypkg[ @ https://svcacct:ghp_SUPERSECRETTOKEN123@pypi.internal.corp/x";
        let line_table = LineOffsetTable::new(content);
        let err = PypiParser
            .parse_pep508_requirement(content, None, content, &line_table)
            .expect_err("unterminated extras clause must fail to parse");

        let PypiError::InvalidDependencySpec { source } = err else {
            panic!("expected InvalidDependencySpec, got {err:?}");
        };

        let displayed = source.to_string();
        let debugged = format!("{source:?}");
        for rendered in [&displayed, &debugged] {
            assert!(
                !rendered.contains("ghp_SUPERSECRETTOKEN123") && !rendered.contains("svcacct"),
                "Pep508ParseError must never echo the credential directly: {rendered:?}"
            );
        }
    }
}
