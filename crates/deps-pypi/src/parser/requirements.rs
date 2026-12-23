//! Line-oriented parsing for `requirements.txt` / `constraints.txt` — pip's
//! requirements file format.
//!
//! Every requirement line is routed through the shared
//! [`PypiParser::parse_pep508_requirement`](super::PypiParser) — the same
//! function the `pyproject.toml` paths use — so hover, diagnostics, markers
//! and extras render identically to a PEP 621 dependency string. This
//! module's job is purely to turn free-form line-oriented text into
//! `(requirement text, absolute byte span)` pairs, plus a content gate that
//! keeps prose files that happen to match the routing pattern (e.g.
//! `product-requirements.txt`) from producing spurious network requests and
//! diagnostics.

use super::{ParseResult, PypiParser, RequirementRef, Segment, SourceMap};
use crate::config::PypiIndexConfig;
use crate::error::Result;
use crate::types::{PypiDependencySection, PypiDependencySource};
use deps_core::RewriteRestriction;
use deps_core::lsp_helpers::LineOffsetTable;
use deps_core::net_policy::RegistryAccessPolicy;
use deps_core::operator_routing::PIP_OPTIONS_NAMING_NO_SOURCE;
use url::Url;

/// Pip option tokens recognized on an option line (a line whose first
/// whitespace-delimited token starts with `-`). Matched by exact equality
/// against the token's name — the part before an `=` for the long `--opt=value`
/// spelling — see `parse_requirements` — so an unrecognized `-`-leading line
/// (e.g. a markdown bullet `- item`) is not silently treated as an option.
const KNOWN_OPTIONS: &[&str] = &[
    "-r",
    "-c",
    "-e",
    "-i",
    "-f",
    "--requirement",
    "--constraint",
    "--editable",
    "--index-url",
    "--extra-index-url",
    "--find-links",
    "--trusted-host",
    "--pre",
    "--no-binary",
    "--only-binary",
    "--no-index",
    "--prefer-binary",
    "--require-hashes",
    "--use-feature",
    "--global-option",
    "--config-settings",
    "--hash",
];

/// URL/scheme prefixes of a nameless requirement (§3.6): a bare direct
/// reference with no package name, which must never reach the PEP 508
/// parser but also must not count as a parse failure.
const NAMELESS_URL_PREFIXES: &[&str] = &["http://", "https://", "git+", "file:"];

/// Archive file suffixes of a nameless requirement (a bare wheel/sdist path).
const NAMELESS_ARCHIVE_SUFFIXES: &[&str] = &[".whl", ".tar.gz", ".tar.bz2", ".tar.xz", ".zip"];

impl PypiParser {
    /// Parses a `requirements.txt`/`constraints.txt` file (pip's
    /// requirements file format) and extracts all dependencies.
    ///
    /// Reuses the shared PEP 508 machinery
    /// (`PypiParser::parse_pep508_requirement`) for every requirement line,
    /// so hover, diagnostics, markers and extras render identically to
    /// `pyproject.toml`. A line that fails to parse is logged and skipped
    /// rather than failing the whole file — a requirements file is
    /// free-form text under active editing, and a half-typed line must not
    /// blank out hover for every other dependency.
    ///
    /// Applies a content gate before returning: since `.txt` is routed here
    /// by filename pattern rather than a fixed name, a prose file that
    /// happens to match (`product-requirements.txt`) would otherwise send a
    /// PyPI request and emit an "Unknown package" warning for every
    /// single-word line. The gate keeps the parsed dependencies only if the
    /// file shows a strong pip signal — a recognized option, or a
    /// successfully parsed line whose dependency carries a version
    /// requirement or a Git/URL source — or, when `require_strong_signal` is
    /// `false`, more lines parsed than failed — real prose fails every line,
    /// but a hand-written unpinned `requests\nflask\nnumpy` (or that file
    /// mid-edit, with one partially typed line) survives. The signal is read
    /// off the *parsed* dependency rather than scanned from raw text, so an
    /// operator- or `@`-looking substring inside a prose sentence (an email
    /// address, a comparison) cannot short-circuit the gate.
    ///
    /// `require_strong_signal` drops that ratio-based arm entirely, requiring
    /// the strong-signal check alone. Set this when the caller routed to this
    /// parser via a weaker signal than a basename match — PyPI's
    /// `requirements/*.txt` [`EcosystemBase::manifest_directory_patterns`](deps_core::EcosystemBase::manifest_directory_patterns)
    /// fallback matches *every* `.txt` file under a directory literally named
    /// `requirements/`, including requirements-engineering docs folders with
    /// no relation to Python; without this, prose lines that happen to parse
    /// as bare PEP 508 names (`"Introduction"`, `"Scope"`) can still clear the
    /// ratio arm and trigger live PyPI lookups on what is not a manifest at
    /// all (#452 S6).
    ///
    /// # Errors
    ///
    /// Never actually errs — the `Result` return type exists for symmetry
    /// with [`PypiParser::parse_content`](super::PypiParser::parse_content).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use deps_pypi::parser::PypiParser;
    /// use url::Url;
    ///
    /// let parser = PypiParser::new();
    /// let uri = Url::from_file_path("/project/requirements.txt").unwrap();
    /// let result = parser
    ///     .parse_requirements("requests==2.31.0\nflask>=3.0\n", &uri, false)
    ///     .unwrap();
    /// assert_eq!(result.dependencies.len(), 2);
    /// ```
    pub fn parse_requirements(
        &self,
        content: &str,
        uri: &Url,
        require_strong_signal: bool,
    ) -> Result<ParseResult> {
        self.parse_requirements_with_policy(
            content,
            uri,
            require_strong_signal,
            &RegistryAccessPolicy::default(),
        )
    }

    /// Like [`Self::parse_requirements`], but resolves `--index-url`/`--extra-index-url`
    /// declarations (spec FR-001–FR-006) against `policy` rather than the default
    /// (`public_only`) — the production entry point `PypiEcosystem` calls, threading through
    /// its own live `RegistryAccessPolicy` handle.
    ///
    /// # Errors
    ///
    /// Same as [`Self::parse_requirements`] — never actually errs.
    pub fn parse_requirements_with_policy(
        &self,
        content: &str,
        uri: &Url,
        require_strong_signal: bool,
        policy: &RegistryAccessPolicy,
    ) -> Result<ParseResult> {
        // Two-pass parse (fixes S2): pip applies `--index-url`/`--extra-index-url`
        // file-wide, not from-this-line-down, so every declaration must be collected before
        // any dependency's source is resolved — a dependency declared *before* a late
        // `--index-url` line must still route through it.
        let line_table = LineOffsetTable::new(content);
        let config = collect_index_config(content, &line_table, policy);
        let mut dependencies = Vec::new();
        let mut document_links = Vec::new();
        let mut blocked_registries = Vec::new();
        let mut rejected_registries = Vec::new();
        let mut invalid_declarations = Vec::new();
        let mut strong_signal = false;
        let mut failed_lines: usize = 0;
        let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
        let mut invalid_budget =
            deps_core::InvalidDeclarationBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

        for logical in logical_lines(content, &line_table) {
            // Cut at the first `#` at index 0 or preceded by ASCII
            // whitespace (pip's own `COMMENT_RE`), which protects URL
            // fragments (`#egg=name`) that are never whitespace-preceded.
            // Deliberately quote-unaware, matching pip's identical behavior:
            // `pkg==1.0; extra == "a #b"` mis-cuts inside the quoted marker,
            // same as it would in pip itself.
            let without_comment = strip_comment(&logical.text);
            let text = without_comment.trim();
            if text.is_empty() {
                continue;
            }

            let leading_ws = without_comment.len() - without_comment.trim_start().len();
            let map = SourceMap::new(&logical.segments).shifted(leading_ws);

            // Option lines: recognized by an exact match on the token's name
            // (accepting both `--opt value` and `--opt=value` spellings) so
            // an unrecognized `-`-leading line (a markdown bullet `- item`)
            // counts as a parse failure instead of being silently skipped.
            if let Some(first_token) = text.split_whitespace().next()
                && first_token.starts_with('-')
            {
                let option_name = first_token.split('=').next().unwrap_or(first_token);
                if KNOWN_OPTIONS.contains(&option_name) {
                    strong_signal = true;
                    if matches!(option_name, "-r" | "-c" | "--requirement" | "--constraint")
                        && let Some((target, target_offset)) =
                            extract_option_target(first_token, text)
                    {
                        document_links.push(RequirementRef {
                            range: map.range(
                                content,
                                &line_table,
                                target_offset,
                                target_offset + target.len(),
                            ),
                            target: target.to_string(),
                        });
                    }
                } else {
                    failed_lines += 1;
                }
                continue;
            }

            // Per-requirement options (`--hash=...`, `--global-option=...`):
            // cut at the first whitespace-delimited `--` token.
            let (req_text, had_hash_option) = split_requirement_options(text);
            let req_text = req_text.trim_end();
            if req_text.is_empty() {
                continue;
            }

            // A bare URL, filesystem path, or archive file has no package
            // name and must never reach the PEP 508 parser, but is not a
            // parse failure either — `name @ https://...` (which does have
            // a name) is unaffected and falls through to the parser below.
            if is_nameless_requirement(req_text) {
                continue;
            }

            // Over-cap lines are skipped unparsed (#796); below the cap a line takes a slot
            // only once it parses as a valid dependency (#2283).
            if budget.reject_if_exhausted() {
                continue;
            }

            match self.parse_pep508_requirement(req_text, Some(map), content, &line_table) {
                Ok(mut dep) => {
                    dep.section = PypiDependencySection::Requirements;
                    if had_hash_option {
                        dep.rewrite_restriction = Some(RewriteRestriction::HashPinned);
                    }
                    // A strong signal is derived from the *parsed* dependency,
                    // not a raw-text scan of the line: scanning for tokens like
                    // `@` or `>=` over free-form text is fooled by an email
                    // address or a comparison-looking sentence fragment
                    // ("Author: jane@example.com"), which would otherwise
                    // short-circuit the gate this heuristic exists to enforce.
                    if !strong_signal
                        && (dep.version_req.is_some()
                            || matches!(
                                dep.source,
                                PypiDependencySource::Git { .. } | PypiDependencySource::Url { .. }
                            ))
                    {
                        strong_signal = true;
                    }
                    // FR-002/003/005/006: a plain registry-sourced dependency routes through
                    // this file's collected `--index-url`/`--extra-index-url` config; a
                    // Git/Path/Url-sourced one is untouched — those have no PyPI index
                    // routing concept.
                    if dep.source == PypiDependencySource::Registry {
                        (dep.source, dep.index_route) = config.resolve_for(None);
                        dep.index_declaration = config.declaration_for(None);
                        if let Some(classification) = config.blocked_class_for(None) {
                            blocked_registries.push(classification.into_occurrence(dep.name_range));
                        } else if let Some(classification) = config.rejected_reason_for(None) {
                            rejected_registries
                                .push(classification.into_occurrence(dep.name_range));
                        }
                    }
                    dependencies.extend(budget.admit(dep));
                }
                // A length-cap rejection is "we refused to parse this",
                // not evidence the file isn't a requirements file — unlike
                // a genuine syntax error, it must not count toward
                // `failed_lines`, or a handful of oversized lines could
                // starve the keep heuristic below and blank hover/diagnostics
                // for every legitimate dependency in the file.
                Err(crate::error::PypiError::RequirementTooLong { len, max }) => {
                    tracing::warn!(
                        "Requirements line too long ({len} bytes, max {max}), skipping: {}",
                        super::truncate_for_log(req_text)
                    );
                }
                Err(e) => {
                    tracing::debug!(
                        "Failed to parse requirements line '{}': {}",
                        super::truncate_for_log(req_text),
                        e.reason_for_log()
                    );
                    failed_lines += 1;
                    if looks_like_requirement(req_text) {
                        invalid_budget.record_with(&mut invalid_declarations, || {
                            deps_core::InvalidDeclarationOccurrence {
                                range: map.range(content, &line_table, 0, req_text.len()),
                                key: super::invalid_requirement_key(req_text).to_owned(),
                                reason: super::invalid_requirement_reason(&e),
                            }
                        });
                    }
                }
            }
        }

        let keep = strong_signal
            || (!require_strong_signal
                && !dependencies.is_empty()
                && failed_lines < dependencies.len());

        Ok(ParseResult {
            dependencies: if keep { dependencies } else { Vec::new() },
            workspace_root: None,
            uri: uri.clone(),
            document_links: if keep { document_links } else { Vec::new() },
            // Any `--index-url`/`--extra-index-url` occurrence sets `strong_signal` (it's a
            // `KNOWN_OPTIONS` entry), so `keep` is always true whenever `config` has anything
            // to register — gating on `keep` here only ever discards chains for a prose file
            // that was never going to register any, never a real one.
            resolved_chains: if keep {
                config.resolved_chains()
            } else {
                Vec::new()
            },
            blocked_registries: if keep { blocked_registries } else { Vec::new() },
            rejected_registries: if keep {
                rejected_registries
            } else {
                Vec::new()
            },
            dependency_truncation: if keep { budget.truncation() } else { None },
            invalid_declarations: if keep {
                invalid_declarations
            } else {
                Vec::new()
            },
        })
    }
}

/// One requirement line as pip reads it: `\`-continued physical lines joined.
struct LogicalLine {
    text: String,
    segments: Vec<Segment>,
}

/// Joins physical lines the way pip's `join_lines` does: a line ending in `\` continues on the
/// next one, unless it is a comment line, which also ends a continuation.
///
/// A leading BOM is skipped rather than stripped from `content`, which would desync every later
/// offset from the document the editor holds.
fn logical_lines<'a>(
    content: &'a str,
    line_table: &'a LineOffsetTable,
) -> impl Iterator<Item = LogicalLine> + 'a {
    let mut lines = content.lines().enumerate();
    std::iter::from_fn(move || {
        let mut logical = LogicalLine {
            text: String::new(),
            segments: Vec::new(),
        };
        for (line_idx, raw_line) in lines.by_ref() {
            let Some(mut physical) = line_table.line_start(line_idx) else {
                continue;
            };
            let mut line = raw_line;
            if line_idx == 0
                && let Some(stripped) = line.strip_prefix('\u{feff}')
            {
                physical += line.len() - stripped.len();
                line = stripped;
            }
            let is_comment = line.trim_start().starts_with('#');
            // Keeps the comment whitespace-preceded once appended to a continuation.
            if is_comment && !logical.segments.is_empty() {
                logical.text.push(' ');
            }
            let continued = line.strip_suffix('\\').filter(|_| !is_comment);
            logical.segments.push(Segment {
                logical: logical.text.len(),
                physical,
            });
            logical
                .text
                .push_str(continued.map_or(line, |l| l.trim_end_matches('\\')));
            if continued.is_none() {
                return Some(logical);
            }
        }
        (!logical.segments.is_empty()).then_some(logical)
    })
}

/// Pass 1 of the two-pass parse (fixes S2): scans every logical line of `content` and
/// collects every `--index-url <url>`/`--index-url=<url>`/`-i <url>`/`--extra-index-url
/// <url>`/`--extra-index-url=<url>` occurrence into a [`PypiIndexConfig`], regardless of its
/// position relative to any dependency line.
fn collect_index_config(
    content: &str,
    line_table: &LineOffsetTable,
    policy: &RegistryAccessPolicy,
) -> PypiIndexConfig {
    let mut config = PypiIndexConfig::new();

    for logical in logical_lines(content, line_table) {
        let trimmed = strip_comment(&logical.text).trim();

        let Some(first_token) = trimmed.split_whitespace().next() else {
            continue;
        };
        if !first_token.starts_with('-') {
            continue;
        }

        if trimmed.split_whitespace().any(declares_index) {
            config.declare_without_index();
        }

        let option_name = first_token.split('=').next().unwrap_or(first_token);
        if !matches!(option_name, "--index-url" | "-i" | "--extra-index-url") {
            continue;
        }

        let Some((target, _offset)) = extract_option_target(first_token, trimmed) else {
            continue;
        };

        match option_name {
            "--index-url" | "-i" => config.set_primary(target, policy),
            "--extra-index-url" => config.add_extra(target, policy),
            _ => unreachable!("matched above"),
        }
    }

    config
}

/// Whether an option-line token may say where packages come from: anything not known to name
/// no source. Attached short values (`-ihttps://...`) and quoted options count too.
fn declares_index(token: &str) -> bool {
    let token = token.trim_start_matches(['"', '\'']);
    if !token.starts_with('-') || token == "-" {
        return false;
    }
    let name = if token.starts_with("--") {
        token.split('=').next()
    } else {
        token.get(..2)
    };
    let name = name.unwrap_or(token).trim_end_matches(['"', '\'']);
    !PIP_OPTIONS_NAMING_NO_SOURCE.contains(&name)
        && !matches!(name, "-r" | "--requirement" | "-c" | "--constraint")
}

/// Extracts the target path/URL text and its byte offset within `text` for a
/// `-r`/`-c`/`--requirement`/`--constraint` option line — either the
/// `--long=value` spelling (target sliced out of `text` right after the
/// matched `=`) or the space-separated spelling (target is whatever follows
/// `first_token`, whitespace-trimmed). Returns `None` when the option carries
/// no target text at all (a bare `-r` with nothing after it).
// Indexes `text` with offsets derived from `first_token`/ASCII `find`s (`=`, whitespace).
// Sound only because every caller passes a `text` whose leading token IS `first_token`
// (verified by construction at the single call site), so `first_token.len()` and
// `eq_idx`/`value_end`/`leading_ws` (all ASCII-byte offsets) are always char boundaries.
fn extract_option_target<'a>(first_token: &str, text: &'a str) -> Option<(&'a str, usize)> {
    if let Some(eq_idx) = first_token.find('=') {
        #[expect(
            clippy::string_slice,
            reason = "the caller passes `text` starting with `first_token`; the other bounds are ASCII"
        )]
        let after_eq = &text[eq_idx + 1..];
        // Bounded to just this token's own value (validator finding S2) — a later option on
        // the same line (e.g. `--index-url=https://x --trusted-host x`) must not be swallowed
        // into the value, which could otherwise silently produce a mangled-but-technically-
        // parseable URL once whitespace gets percent-encoded rather than a clean parse
        // failure.
        let value_end = after_eq.find(char::is_whitespace).unwrap_or(after_eq.len());
        #[expect(
            clippy::string_slice,
            reason = "the caller passes `text` starting with `first_token`; the other bounds are ASCII"
        )]
        let target = &after_eq[..value_end];
        return (!target.is_empty()).then_some((target, eq_idx + 1));
    }

    #[expect(
        clippy::string_slice,
        reason = "the caller passes `text` starting with `first_token`; the other bounds are ASCII"
    )]
    let rest = &text[first_token.len()..];
    let leading_ws = rest.len() - rest.trim_start().len();
    #[expect(
        clippy::string_slice,
        reason = "the caller passes `text` starting with `first_token`; the other bounds are ASCII"
    )]
    let after_ws = &rest[leading_ws..];
    // Same bound as the `=`-spelling branch above — stop at the next whitespace run rather
    // than capturing the rest of the line, which would otherwise include any further option
    // present on the same line.
    let value_end = after_ws.find(char::is_whitespace).unwrap_or(after_ws.len());
    #[expect(
        clippy::string_slice,
        reason = "the caller passes `text` starting with `first_token`; the other bounds are ASCII"
    )]
    let target = &after_ws[..value_end];
    (!target.is_empty()).then_some((target, first_token.len() + leading_ws))
}

/// Cuts `line` at the first `#` that is at index 0 or preceded by ASCII
/// whitespace, matching pip's `COMMENT_RE = r'(^|\s+)#.*$'`.
// `i` is a byte index that holds ASCII `b'#'`, so it is always a char boundary.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    // `i == 0` short-circuits before `bytes[i - 1]` is evaluated whenever `i == 0`.
    for (i, &b) in bytes.iter().enumerate() {
        #[expect(
            clippy::indexing_slicing,
            reason = "`i - 1` is evaluated only when `i > 0`"
        )]
        let starts_comment = b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace());
        if starts_comment {
            #[expect(clippy::string_slice, reason = "`i` is the offset of an ASCII `#`")]
            let code = &line[..i];
            return code;
        }
    }
    line
}

/// Splits `text` at the first whitespace-delimited token starting with
/// `--` (a per-requirement option like `--hash=sha256:...`), returning the
/// requirement text before it and whether a `--hash`/`--hash=...` token was
/// present anywhere on the line.
// `offset` is derived by pointer arithmetic from `token`, a genuine subslice of `text`
// produced by `split_whitespace`, so it is always a char boundary.
fn split_requirement_options(text: &str) -> (&str, bool) {
    let had_hash = text
        .split_whitespace()
        .any(|tok| tok == "--hash" || tok.starts_with("--hash="));

    for token in text.split_whitespace() {
        if token.starts_with("--") {
            let offset = text.substr_range(token).map_or_default(|range| range.start);
            #[expect(
                clippy::string_slice,
                reason = "`token` is a subslice of `text`, so its offset is a char boundary"
            )]
            let head = text[..offset].trim_end();
            return (head, had_hash);
        }
    }

    (text, had_hash)
}

/// True for a bare URL, filesystem path, or archive file — a line with no
/// package name that must not reach `parse_pep508_requirement`. A `name @
/// https://…/x.tar.gz` direct reference has a name before the `@` and is
/// deliberately NOT nameless, even though it ends in an archive suffix.
fn is_nameless_requirement(text: &str) -> bool {
    if NAMELESS_URL_PREFIXES.iter().any(|p| text.starts_with(p)) {
        return true;
    }
    // `.[extra] ; marker` names the current or parent directory, not a package.
    let path = text.split(';').next().unwrap_or(text).trim_end();
    let path = path
        .strip_suffix(']')
        .and_then(|path| path.split_once('['))
        .map_or(path, |(path, _extras)| path);
    if matches!(path, "." | "..")
        || text.starts_with("./")
        || text.starts_with("../")
        || text.starts_with('/')
    {
        return true;
    }
    !text.contains('@') && NAMELESS_ARCHIVE_SUFFIXES.iter().any(|s| text.ends_with(s))
}

/// Whether an unparsable line was meant as a requirement. A local path without `./` and an
/// environment-variable reference are things pip accepts that this parser does not read.
fn looks_like_requirement(text: &str) -> bool {
    !text.contains('$') && (text.contains('@') || !text.contains(['/', '\\']))
}

#[cfg(test)]
// Fixtures are single-line ASCII literals with hand-computed byte offsets.
#[expect(
    clippy::string_slice,
    reason = "test code slicing ASCII fixtures at known offsets"
)]
mod tests {
    use super::*;
    use deps_core::test_util::recognised;

    use std::assert_matches;

    fn test_uri() -> Url {
        deps_core::test_util::test_uri("/test/requirements.txt")
    }

    fn parse(content: &str) -> ParseResult {
        PypiParser::new()
            .parse_requirements(content, &test_uri(), false)
            .unwrap()
    }

    /// Like [`parse`], but with `require_strong_signal: true` — the gate a
    /// directory-pattern-only match (`requirements/base.txt`) gets (#452 S6).
    fn parse_strict(content: &str) -> ParseResult {
        PypiParser::new()
            .parse_requirements(content, &test_uri(), true)
            .unwrap()
    }

    fn all_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(deps_core::net_policy::WorkspaceRegistryAccess::All)
    }

    /// Like [`parse`], but threading an explicit policy through
    /// [`PypiParser::parse_requirements_with_policy`] — the entry point T003's own tests use.
    fn parse_with_policy(content: &str, policy: &RegistryAccessPolicy) -> ParseResult {
        PypiParser::new()
            .parse_requirements_with_policy(content, &test_uri(), false, policy)
            .unwrap()
    }

    // --- Basics ---

    #[test]
    fn test_basic_pinned() {
        let result = parse("requests==2.31.0\n");
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "requests");
        assert_eq!(
            result.dependencies[0]
                .version_req
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("==2.31.0")
        );
    }

    #[test]
    fn test_basic_range() {
        let result = parse("flask>=3.0,<4\n");
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "flask");
    }

    #[test]
    fn test_bare_name_no_specifier() {
        let result = parse("requests==1.0.0\nflask\n");
        let flask = result
            .dependencies
            .iter()
            .find(|d| d.name == "flask")
            .unwrap();
        assert_eq!(flask.version_req, None);
    }

    #[test]
    fn test_extras() {
        let result = parse("requests==1.0.0\nflask[async,dotenv]>=3.0\n");
        let flask = result
            .dependencies
            .iter()
            .find(|d| d.name == "flask")
            .unwrap();
        assert_eq!(flask.extras, vec!["async", "dotenv"]);
    }

    #[test]
    fn test_tilde_equal() {
        let result = parse("numpy ~= 1.24\n");
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "numpy");
    }

    #[test]
    fn test_spaces_around_operator() {
        let result = parse("requests == 2.31.0\n");
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "requests");
    }

    // --- Spaced extras (S3): version_range must slice to exactly the source text ---

    fn slice(content: &str, range: deps_core::position::Range) -> String {
        let table = LineOffsetTable::new(content);
        let start = table.position_to_byte_offset(content, range.start);
        let end = table.position_to_byte_offset(content, range.end);
        content[start..end].to_string()
    }

    #[test]
    fn test_spaced_extras_version_range() {
        let content = "flask[async, dotenv]>=3.0\n";
        let result = parse(content);
        let dep = &result.dependencies[0];
        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice(content, version_range), ">=3.0");
    }

    #[test]
    fn test_spaced_extras_and_spaced_operator_version_range() {
        let content = "flask [async] >= 3.0\n";
        let result = parse(content);
        let dep = &result.dependencies[0];
        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice(content, version_range), ">= 3.0");
    }

    #[test]
    fn test_dotted_source_name_version_range() {
        let content = "my__pkg==1.0\n";
        let result = parse(content);
        let dep = &result.dependencies[0];
        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice(content, version_range), "==1.0");
    }

    // --- Positions ---

    #[test]
    fn test_indented_line_position() {
        let content = "  requests==2.0\n";
        let result = parse(content);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name_range.start.character, 2);
    }

    #[test]
    fn test_position_after_non_ascii_comment() {
        let content = "# héllo wörld\nrequests==2.0\n";
        let result = parse(content);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name_range.start.line, 1);
        assert_eq!(dep.name_range.start.character, 0);
    }

    #[test]
    fn test_last_line_no_trailing_newline() {
        let content = "requests==2.0\nflask==1.0";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 2);
        let flask = result
            .dependencies
            .iter()
            .find(|d| d.name == "flask")
            .unwrap();
        assert_eq!(flask.name_range.start.line, 1);
    }

    // --- CRLF (M2) ---

    #[test]
    fn test_crlf_line_endings_positions_correct() {
        let content = "requests==1.0\r\nflask==2.0\r\nnumpy==3.0\r\n";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 3);
        let numpy = result
            .dependencies
            .iter()
            .find(|d| d.name == "numpy")
            .unwrap();
        assert_eq!(numpy.name_range.start.line, 2);
        assert_eq!(numpy.name_range.start.character, 0);
    }

    // --- BOM (M3) ---

    #[test]
    fn test_bom_on_first_line() {
        let content = "\u{feff}requests==2.0\nflask==1.0\n";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 2);
        let requests = result
            .dependencies
            .iter()
            .find(|d| d.name == "requests")
            .unwrap();
        assert_eq!(requests.name_range.start.line, 0);
        // The BOM counts as one UTF-16 code unit, same as the editor's own
        // column count for that position — see module docs on BOM handling.
        assert_eq!(requests.name_range.start.character, 1);
        let flask = result
            .dependencies
            .iter()
            .find(|d| d.name == "flask")
            .unwrap();
        assert_eq!(flask.name_range.start.line, 1);
        assert_eq!(flask.name_range.start.character, 0);
    }

    // --- UTF-8 boundary (M1) — exercised at the deps-core level; see
    // `deps_core::lsp_helpers` tests for `byte_offset_to_position`.

    // --- Comments ---

    #[test]
    fn test_full_line_comment() {
        let result = parse("# just a comment\nrequests==1.0\n");
        assert_eq!(result.dependencies.len(), 1);
    }

    #[test]
    fn test_trailing_comment() {
        let result = parse("requests==1.0  # pinned for compat\n");
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "requests");
    }

    #[test]
    fn test_hash_in_url_fragment_not_cut() {
        // `#egg=` immediately follows a non-whitespace character, so it is
        // not treated as a comment start.
        let content = "mylib @ https://example.com/mylib.tar.gz#egg=mylib\n";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "mylib");
    }

    #[test]
    fn test_hash_with_no_preceding_whitespace_not_cut() {
        let content = "requests==1.0#nospace\n";
        // The whole line (no valid PEP 508 text after the mis-included `#nospace`)
        // fails to parse as a well-formed requirement; the point of this test is
        // only that `strip_comment` did NOT cut before the `#`.
        let without_comment = strip_comment(content.trim_end());
        assert_eq!(without_comment, "requests==1.0#nospace");
    }

    #[test]
    fn test_quoted_marker_hash_mis_cut_matches_pip() {
        // Accepted, pip-matching behavior (M6): the comment stripper is
        // quote-unaware, so a `#` inside a quoted marker value is still cut
        // if whitespace-preceded, exactly like pip's own `COMMENT_RE`.
        let content = "pkg==1.0; extra == \"a #b\"\n";
        let without_comment = strip_comment(content.trim_end());
        assert_eq!(without_comment, "pkg==1.0; extra == \"a ");
    }

    // --- Markers ---

    #[test]
    fn test_marker_on_line() {
        let result = parse("pkg==1.0; python_version < \"3.9\"\n");
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].markers.is_some());
    }

    #[test]
    fn test_compound_marker_on_line() {
        let content = "pkg==1.0; sys_platform == 'win32' and python_version >= '3.8'\n";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 1);
        let markers = result.dependencies[0].markers.as_ref().unwrap();
        assert!(markers.contains("sys_platform"));
    }

    #[test]
    fn test_oversized_marker_on_line_skips_normalization() {
        let long_marker: String = "os_name == 'a' or ".repeat(200) + "os_name == 'a'";
        assert!(long_marker.len() > super::super::MAX_MARKER_LEN);
        let content = format!("pkg==1.0; {long_marker}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].markers, Some(long_marker));
    }

    #[test]
    fn test_deeply_nested_marker_on_line_skips_normalization() {
        let depth = 1000;
        let nested_marker = format!("{}os_name == 'a'{}", "(".repeat(depth), ")".repeat(depth));
        assert!(nested_marker.len() < super::super::MAX_MARKER_LEN);
        let content = format!("pkg==1.0; {nested_marker}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].markers, Some(nested_marker));
    }

    // --- Requirement length cap (issue #229) ---

    #[test]
    fn test_oversized_extras_list_rejected_fast() {
        // Regression test for #229: `pep508_rs` 0.9.2 parses an extras list
        // in O(n²). Before the length cap, a single line this size would
        // take on the order of seconds to parse (extrapolating the measured
        // quadratic growth); with the cap it is rejected in O(1) and the
        // rest of the file still parses normally.
        let result = deps_core::test_util::scaling::assert_scaling(
            "oversized extras line rejection",
            deps_core::test_util::scaling::ExpectedGrowth::Linear,
            500_000, // ~1 MiB extras list
            |pairs| {
                let oversized_requirement = format!("pkg[{}]==1.0", "a,".repeat(pairs));
                assert!(oversized_requirement.len() > super::super::MAX_REQUIREMENT_LEN);
                format!("{oversized_requirement}\ngood-pkg==2.0\n")
            },
            |content| parse(content),
        );
        // The oversized line is skipped entirely (never handed to
        // `pep508_rs`), but the rest of the file is unaffected.
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "good-pkg");
    }

    #[test]
    fn test_oversized_line_rejection_does_not_count_as_failed_line() {
        // Regression test for critic finding S2: a length-cap rejection must
        // not count toward `failed_lines`, which feeds the "is this really a
        // requirements file" keep heuristic. Bare package names (no version
        // specifier, no strong signal) alone are kept only while
        // `failed_lines < dependencies.len()`; before the fix, 3 oversized
        // lines pushed `failed_lines` past that threshold and blanked the
        // whole file, including the two legitimate bare-name dependencies.
        let huge_extras = "a,".repeat(500_000);
        let oversized = format!("pkg[{huge_extras}]==1.0");
        assert!(oversized.len() > super::super::MAX_REQUIREMENT_LEN);
        let content = format!("{oversized}\n{oversized}\n{oversized}\nrequests\nflask\n");

        let result = parse(&content);

        let mut names: Vec<&str> = result
            .dependencies
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, vec!["flask", "requests"]);
    }

    #[test]
    fn test_requirement_length_boundary() {
        // Regression test for critic finding M1: pins the 4096/4097 boundary
        // against the requirement string's own length, not incidental file
        // length. A single extra name made entirely of 'a' gives exact,
        // syntactically-valid control over the total byte length.
        let build = |total_len: usize| {
            let fixed = "pkg[]==1.0".len();
            format!("pkg[{}]==1.0", "a".repeat(total_len - fixed))
        };
        let max = super::super::MAX_REQUIREMENT_LEN;

        let at_cap = build(max);
        assert_eq!(at_cap.len(), max);
        let result = parse(&format!("{at_cap}\n"));
        assert_eq!(
            result.dependencies.len(),
            1,
            "a requirement exactly at the cap must be accepted"
        );

        let over_cap = build(max + 1);
        assert_eq!(over_cap.len(), max + 1);
        let result = parse(&format!("{over_cap}\n"));
        assert_eq!(
            result.dependencies.len(),
            0,
            "a requirement one byte over the cap must be rejected"
        );
    }

    #[test]
    fn test_marker_extras_bracket_injection_rejected() {
        // Regression test for #261: a `;` landing before an oversized
        // extras/version tail (rather than before an actual marker) must not
        // have that tail stored verbatim on `markers`.
        let huge_extras = "a".repeat(60_000);
        let content = format!("pkg;[{huge_extras}]==1.0\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "pkg");
        assert_eq!(result.dependencies[0].markers, None);
    }

    #[test]
    fn test_marker_keyword_repeated_without_separators_rejected() {
        // Regression test for the substring-only `looks_like_marker` bypass:
        // a marker variable name repeated with no separators contains
        // "extra" as a substring but tokenizes as one giant unrecognized
        // identifier, not a real reference to the `extra` marker variable.
        let garbage = "extra".repeat(1600);
        assert!(garbage.len() > super::super::MAX_MARKER_LEN);
        let content = format!("pkg; {garbage}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "pkg");
        assert_eq!(result.dependencies[0].markers, None);
    }

    #[test]
    fn test_marker_keyword_padded_with_unquoted_garbage_rejected() {
        // Regression test for the substring-only `looks_like_marker` bypass:
        // a real marker variable followed by an unquoted run of filler bytes
        // used to pass (keyword present as a substring, all bytes in the
        // allowed character set); the filler is not a quoted string literal,
        // a known identifier, or an operator, so it must now be rejected.
        let filler = "A".repeat(5000);
        let raw_marker = format!("python_version <{filler}>");
        assert!(raw_marker.len() > super::super::MAX_MARKER_LEN);
        let content = format!("pkg; {raw_marker}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "pkg");
        assert_eq!(result.dependencies[0].markers, None);
    }

    #[test]
    fn test_marker_repeated_token_no_operator_rejected() {
        // Regression test for the reviewer's residual #261 bypass: bare
        // whitespace-separated repetition of a recognized marker variable,
        // with no comparison operator anywhere, used to still tokenize as
        // "marker-shaped" (at least one recognized token present) and be
        // retained verbatim.
        let garbage = "python_version ".repeat(500);
        let content = format!("pkg; {garbage}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "pkg");
        assert_eq!(result.dependencies[0].markers, None);
    }

    #[test]
    fn test_marker_and_joined_repeated_token_no_operator_rejected() {
        // Same bypass shape, joined by `and` instead of bare whitespace —
        // still no comparison operator anywhere in the text.
        let garbage = "python_version and ".repeat(400) + "python_version";
        let content = format!("pkg; {garbage}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "pkg");
        assert_eq!(result.dependencies[0].markers, None);
    }

    #[test]
    fn test_marker_chained_comparison_rejected() {
        // Regression test for the reviewer's round-3 #261 bypass: chained
        // comparisons share one operand across more than one clause
        // (`a == b == c == ...`), which PEP 508's grammar has no production
        // for — `pep508_rs` itself rejects a short version of this shape
        // outright.
        let chain = "python_version==".repeat(500) + "python_version";
        assert!(chain.len() > super::super::MAX_MARKER_LEN);
        let content = format!("pkg; {chain}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "pkg");
        assert_eq!(result.dependencies[0].markers, None);
    }

    #[test]
    fn test_marker_chained_in_rejected() {
        // Same bypass shape using `in` instead of `==`.
        let chain = "python_version in ".repeat(500) + "python_version";
        assert!(chain.len() > super::super::MAX_MARKER_LEN);
        let content = format!("pkg; {chain}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "pkg");
        assert_eq!(result.dependencies[0].markers, None);
    }

    #[test]
    fn test_oversized_in_operator_marker_still_normalizes() {
        // Legitimate use of the `in` operator must still be preserved
        // through the raw fallback once it's oversized enough to bypass
        // `pep508_rs`'s parser.
        let marker =
            "python_version in '3.8'".to_string() + &" or python_version in '3.8'".repeat(200);
        assert!(marker.len() > super::super::MAX_MARKER_LEN);
        let content = format!("pkg; {marker}\n");
        let result = parse(&content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "pkg");
        assert_eq!(result.dependencies[0].markers, Some(marker));
    }

    // --- Options (§3.4) ---

    #[test]
    fn test_option_lines_skipped_not_failures() {
        let content = "-r base.txt\n--requirement base.txt\n-c constraints.txt\n-e .\n-e git+https://example.com/pkg#egg=pkg\n--index-url https://example.com\n--extra-index-url https://example.com\n--find-links ./wheels\n--pre\nrequests==1.0\n";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "requests");
    }

    #[test]
    fn test_option_lines_equals_form_recognized() {
        // C1 regression: pip accepts both `--index-url URL` and
        // `--index-url=URL`; the `=` form is idiomatic in corporate/internal
        // requirements files and must not count as a parse failure.
        let content = "--index-url=https://internal.example/simple\nrequests\n";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "requests");
    }

    // --- documentLink targets (#452) ---

    #[test]
    fn test_document_links_short_form() {
        let content = "-r other-requirements.txt\n-c constraints.txt\nrequests==1.0\n";
        let result = parse(content);
        assert_eq!(result.document_links.len(), 2);
        assert_eq!(result.document_links[0].target, "other-requirements.txt");
        assert_eq!(result.document_links[1].target, "constraints.txt");
    }

    #[test]
    fn test_document_links_long_form_space_separated() {
        let content = "--requirement base.txt\n--constraint constraints.txt\n";
        let result = parse(content);
        assert_eq!(result.document_links.len(), 2);
        assert_eq!(result.document_links[0].target, "base.txt");
        assert_eq!(result.document_links[1].target, "constraints.txt");
    }

    #[test]
    fn test_document_links_long_form_equals_separated() {
        let content = "--requirement=base.txt\n--constraint=constraints.txt\n";
        let result = parse(content);
        assert_eq!(result.document_links.len(), 2);
        assert_eq!(result.document_links[0].target, "base.txt");
        assert_eq!(result.document_links[1].target, "constraints.txt");
    }

    #[test]
    fn test_document_links_range_slices_to_target_text_only() {
        let content = "-r other-requirements.txt\n";
        let result = parse(content);
        let link = &result.document_links[0];
        assert_eq!(slice(content, link.range), "other-requirements.txt");
    }

    #[test]
    fn test_document_links_ignores_unrelated_options() {
        // Options other than -r/-c/--requirement/--constraint (even other
        // known ones) must never produce a document link.
        let content = "-e .\n--index-url https://example.com\n--pre\nrequests==1.0\n";
        let result = parse(content);
        assert!(result.document_links.is_empty());
    }

    #[test]
    fn test_document_links_bare_option_with_no_target_is_skipped() {
        let content = "-r\nrequests==1.0\n";
        let result = parse(content);
        assert!(result.document_links.is_empty());
    }

    // --- pip-compile shape (S1) ---

    /// #2449: a hash pin keeps its range, so it is checked; only the rewrite is withheld.
    #[test]
    fn test_hash_pinned_requirement_keeps_range_and_restricts_rewrite() {
        for content in [
            "pkg==1.0 \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb\nother==2.0\n",
            "pkg==1.0 --hash=sha256:aaaa\nother==2.0\n",
            "pkg==1.0 \\\r\n    --hash=sha256:aaaa\r\nother==2.0\r\n",
        ] {
            let result = parse(content);
            let [pkg, other] = result.dependencies.as_slice() else {
                panic!("{content:?}: {:?}", result.dependencies);
            };
            assert_eq!(slice(content, pkg.version_range.unwrap()), "==1.0");
            assert_eq!(
                pkg.rewrite_restriction,
                Some(RewriteRestriction::HashPinned)
            );
            assert_eq!(other.rewrite_restriction, None);
        }
    }

    /// #2499: continuation lines are joined before parsing, as pip does.
    #[test]
    fn test_continuation_between_name_and_specifier_keeps_the_pin() {
        for content in [
            "jinja2 \\\n    ==3.1.2\n",
            "jinja2\\\n==3.1.2\n",
            "\u{feff}jinja2 \\\r\n    ==3.1.2\r\n",
            "jinja2 \\\n \\\n    ==3.1.2",
        ] {
            let result = parse(content);
            let dep = &result.dependencies[0];
            assert_eq!(
                dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
                Some("==3.1.2"),
                "{content:?}"
            );
            assert_eq!(slice(content, dep.version_range.unwrap()), "==3.1.2");
            assert_eq!(dep.name_range.start.line, 0);
            assert_eq!(dep.rewrite_restriction, None);
        }
    }

    #[test]
    fn test_position_on_a_continued_specifier_finds_the_dependency() {
        use deps_core::lsp_helpers::DependencyFormatter;
        let result = parse("jinja2 \\\n    ==3.1.2\n");
        let dep = &result.dependencies[0];
        let on = |line, character| {
            crate::formatter::PypiFormatter
                .is_position_on_dependency(dep, deps_core::position::Position::new(line, character))
        };
        assert!(on(0, 2));
        assert!(on(1, 6));
        assert!(!on(1, 20));
    }

    #[test]
    fn test_comment_line_ends_a_continuation() {
        let content = "alpha==1.0 \\\n# note \\\nbeta==2.0\n";
        let result = parse(content);
        let names: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(names, ["alpha", "beta"]);
    }

    /// #2450: the range holds the specifier alone, without parentheses or trailing blanks.
    #[test]
    fn test_specifier_range_excludes_parentheses_and_blanks() {
        for (content, expected) in [
            ("urllib3 (==1.24.1)\n", "==1.24.1"),
            (
                "urllib3 ( >=1.0, <2 ) ; python_version >= \"3\"\n",
                ">=1.0, <2",
            ),
            (
                "flask[async] == 0.12.0 ; python_version >= \"3\"\n",
                "== 0.12.0",
            ),
            ("jinja2 == 2.10  # comment\n", "== 2.10"),
        ] {
            let result = parse(content);
            let range = result.dependencies[0].version_range.unwrap();
            assert_eq!(slice(content, range), expected, "{content:?}");
        }
    }

    /// #2450: a rewrite changes the version text only.
    #[test]
    fn test_rewrite_keeps_specifier_spacing() {
        use deps_core::lsp_helpers::DependencyFormatter;
        let version = deps_core::ConcreteVersion::new("3.1.6");
        for (content, expected) in [
            ("jinja2 == 2.10\n", "== 3.1.6"),
            ("jinja2==2.10\n", "==3.1.6"),
            ("jinja2 >= 2.10, < 3\n", ">= 3.1.6, < 4"),
            ("jinja2 >=2.10, <  3\n", ">=3.1.6, <  4"),
            ("jinja2 <  3, >= 2.10\n", ">= 3.1.6, <  4"),
        ] {
            let result = parse(content);
            let dep = &result.dependencies[0];
            let current = dep.version_req.as_ref().unwrap().as_str();
            let rewritten = crate::formatter::PypiFormatter.format_version_replacing_for(
                dep,
                &version,
                recognised(&crate::formatter::PypiFormatter, current),
            );
            assert_eq!(rewritten, expected, "{content:?}");
        }
    }

    // --- Skipped shapes (§3.6) ---

    #[test]
    fn test_skipped_bare_url() {
        let result = parse("https://example.com/pkg.whl\nrequests==1.0\n");
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "requests");
    }

    #[test]
    fn test_skipped_local_paths() {
        let content = "./local/pkg\n/abs/path\n../rel\n.\nrequests==1.0\n";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "requests");
    }

    #[test]
    fn test_named_direct_reference_kept() {
        let content = "mylib @ https://example.com/mylib.tar.gz\n";
        let result = parse(content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "mylib");
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::Url { .. }
        );
        assert_eq!(result.dependencies[0].version_req, None);
    }

    // --- Robustness ---

    #[test]
    fn test_garbage_line_skipped_surrounding_lines_parse() {
        let content = "requests==1.0\n>>>> merge conflict\nflask==2.0\n!!!\n[\nnumpy==3.0\n";
        let result = parse(content);
        let names: Vec<&str> = result
            .dependencies
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert!(names.contains(&"requests"));
        assert!(names.contains(&"flask"));
        assert!(names.contains(&"numpy"));
    }

    #[test]
    fn test_empty_file() {
        let result = parse("");
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_file_of_only_comments() {
        let result = parse("# one\n# two\n");
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_constraints_txt_parses_identically() {
        let uri = deps_core::test_util::test_uri("/test/constraints.txt");
        let result = PypiParser::new()
            .parse_requirements("requests==1.0\nflask==2.0\n", &uri, false)
            .unwrap();
        assert_eq!(result.dependencies.len(), 2);
        assert!(
            result
                .dependencies
                .iter()
                .all(|d| matches!(d.section, PypiDependencySection::Requirements))
        );
    }

    // --- Content gate (§2.3, S2, N2, N3) ---

    #[test]
    fn test_gate_drops_prose_file() {
        let content = "Product requirements\n\nThe API must be fast.\n- a bullet\n";
        let result = parse(content);
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_gate_keeps_unpinned_hand_written_file() {
        // The `failed_lines < dependencies.len()` relaxation exists for this:
        // no strong signal anywhere, yet all 3 lines parse successfully.
        let result = parse("requests\nflask\nnumpy\n");
        assert_eq!(result.dependencies.len(), 3);
    }

    #[test]
    fn test_gate_survives_mid_typing_edit() {
        // N2: a partially typed 4th line must not wipe the 3 already-valid
        // dependencies. `django >` has a bare `>` NOT followed by a digit,
        // so it is not a strong signal, and fails to parse as PEP 508.
        let result = parse("requests\nflask\nnumpy\ndjango >\n");
        assert_eq!(result.dependencies.len(), 3);
    }

    #[test]
    fn test_gate_bare_less_than_digit_is_strong_signal() {
        let result = parse("flask<4\n");
        assert_eq!(result.dependencies.len(), 1);
    }

    #[test]
    fn test_gate_email_in_prose_does_not_defeat_gate() {
        // C2 regression: an `@` in an email address and no PEP 440 operator
        // anywhere must not set `strong_signal` via a raw-text scan — the
        // signal is derived from the parsed dependency, not the source text.
        // "Overview" alone parses as a bare (unpinned) dependency, so without
        // the fix this file would ship 1 spurious dependency with a network
        // request and an "Unknown package" warning.
        let content = "Requirements Document\n\nAuthor: jane@example.com\nOverview\n";
        let result = parse(content);
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_gate_markdown_bullets_are_failures_not_prose_survivors() {
        // N3: an unrecognized `-`-leading line counts as a failure, so this
        // realistic prose shape (1 dep "Requirements", 2 bullet failures) is
        // dropped rather than producing a spurious "Unknown package" warning.
        let content = "Requirements\n\n- Fast response\n- Scalable\n";
        let result = parse(content);
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_gate_option_only_file_no_panic() {
        let result = parse("-r base.txt\n");
        assert!(result.dependencies.is_empty());
    }

    // --- require_strong_signal: directory-pattern-only gate (#452 S6) ---

    #[test]
    fn test_strict_gate_drops_prose_that_would_survive_ratio_gate() {
        // A requirements-engineering docs file living under a directory literally
        // named `requirements/` is routed to PyPI purely by directory-name
        // convention (`Ecosystem::manifest_directory_patterns`) — far weaker
        // evidence than a basename match. Bare-word lines like "Introduction"/
        // "Scope" parse as valid (unpinned) PEP 508 names, so the ratio-based
        // arm alone keeps this file; `require_strong_signal: true` must still
        // drop it.
        let content = "Introduction\n\nScope\n\nThis document defines the requirements.\n";

        let lenient = parse(content);
        assert!(
            !lenient.dependencies.is_empty(),
            "sanity check: the ratio gate alone would keep this file"
        );

        let strict = parse_strict(content);
        assert!(strict.dependencies.is_empty());
    }

    #[test]
    fn test_strict_gate_still_keeps_file_with_real_pip_option() {
        // A genuine pip option line is a strong signal regardless of the gate
        // mode — `require_strong_signal` only removes the *ratio* arm.
        let content = "-r base.txt\nrequests==1.0\n";
        let result = parse_strict(content);
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.document_links.len(), 1);
    }

    #[test]
    fn test_strict_gate_still_keeps_file_with_version_specifier() {
        let content = "requests==2.31.0\n";
        let result = parse_strict(content);
        assert_eq!(result.dependencies.len(), 1);
    }

    // --- T003: --index-url / --extra-index-url / -i capture (FR-001, US-001, US-002) ---

    #[test]
    fn test_index_url_routes_every_dependency() {
        let content = "--index-url https://pypi.mycorp.example/simple\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    /// #925 (mirrors `deps-cargo`'s
    /// `test_parse_registry_index_literal_blocked_by_policy_populates_blocked_registries`): an
    /// `--index-url` blocked by policy must populate `ParseResult::blocked_registries`, not
    /// just leave the dependency unresolved with no trace.
    #[test]
    fn test_index_url_blocked_by_policy_populates_blocked_registries() {
        let content = "--index-url https://169.254.169.254/simple\nrequests==2.31.0\n";
        let result = parse(content); // default policy is `public_only`
        assert_eq!(
            result.dependencies[0].source,
            PypiDependencySource::CustomRegistry {
                url: "https://169.254.169.254/simple".to_string(),
            },
            "a blocked index must stay unresolved, not silently become AlternateRegistry"
        );
        assert_eq!(result.blocked_registries.len(), 1);
        let occurrence = &result.blocked_registries[0];
        assert_eq!(occurrence.range, result.dependencies[0].name_range);
        assert_eq!(
            occurrence.block.class(),
            deps_core::net_policy::HostClass::CloudMetadata
        );
        assert_eq!(occurrence.raw_value, "https://169.254.169.254/simple");
        assert_eq!(occurrence.declaration_key, "primary");
    }

    /// #1438: an `--index-url` rejected for a reason *other* than a blocked host (an invalid
    /// URL here) must populate `ParseResult::rejected_registries`, mirroring
    /// `test_index_url_blocked_by_policy_populates_blocked_registries` above.
    #[test]
    fn test_index_url_invalid_populates_rejected_registries() {
        let content = "--index-url not-a-valid-url\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(
            result.dependencies[0].source,
            PypiDependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        );
        assert!(
            result.blocked_registries.is_empty(),
            "this is not a BlockedHost rejection, so blocked_registries must stay empty"
        );
        assert_eq!(result.rejected_registries.len(), 1);
        let occurrence = &result.rejected_registries[0];
        assert_eq!(occurrence.range, result.dependencies[0].name_range);
        assert_eq!(
            occurrence.reason,
            deps_core::net_policy::RegistryRejectionReason::InvalidUrl
        );
        assert_eq!(occurrence.raw_value, "not-a-valid-url");
        assert_eq!(occurrence.declaration_key, "primary");
    }

    /// `--index-url=<url>` (equals spelling) is captured identically to the space-separated
    /// form.
    #[test]
    fn test_index_url_equals_spelling() {
        let content = "--index-url=https://pypi.mycorp.example/simple\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    /// `-i` is pip's short alias for `--index-url`.
    #[test]
    fn test_short_dash_i_alias() {
        let content = "-i https://pypi.mycorp.example/simple\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    /// S2 regression: a dependency declared *before* a late `--index-url` line still routes
    /// through it — the two-pass parse's whole reason for existing.
    #[test]
    fn test_index_url_after_dependency_line_still_routes_it() {
        let content = "requests==2.31.0\n--index-url https://pypi.mycorp.example/simple\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. },
            "dependency declared before a late --index-url must still resolve through it, \
             got {:?}",
            result.dependencies[0].source
        );
    }

    /// FR-005(b): `--extra-index-url` alone, no explicit primary — routes through the
    /// extras+implicit-public chain, not plain `Registry`.
    #[test]
    fn test_extra_index_url_alone_routes_through_chain() {
        let content = "--extra-index-url https://extra.example/simple\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    /// FR-006: an explicit `--index-url` that fails validation fails closed
    /// (`CustomRegistry`), not a silent `pypi.org` fallback — the #248-class regression.
    #[test]
    fn test_invalid_index_url_fails_closed() {
        let content = "--index-url not-a-valid-url\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(
            result.dependencies[0].source,
            PypiDependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        );
    }

    /// US-004: no `--index-url`/`--extra-index-url` anywhere -> every dependency stays plain
    /// `Registry`, byte-identical to pre-feature behavior.
    #[test]
    fn test_no_index_declaration_is_plain_registry() {
        let result = parse("requests==2.31.0\nflask>=3.0\n");
        assert_eq!(result.dependencies.len(), 2);
        for dep in &result.dependencies {
            assert_eq!(dep.source, PypiDependencySource::Registry);
        }
    }

    /// Existing `KNOWN_OPTIONS` classification (e.g. `--pre`, `--no-index`) is unaffected by
    /// the new capture logic — an unrelated recognized option still contributes no index
    /// routing.
    #[test]
    fn test_unrelated_known_option_does_not_affect_routing() {
        let content = "--pre\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].source,
            PypiDependencySource::Registry
        );
    }

    /// A direct URL/Git-sourced dependency is untouched by index routing — those have no
    /// PyPI index concept.
    #[test]
    fn test_git_sourced_dependency_untouched_by_index_config() {
        let content = "--index-url https://pypi.mycorp.example/simple\nname @ https://example.com/name.tar.gz\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::Url { .. }
        );
    }

    /// Validator finding S1: a UTF-8 BOM on the first physical line must not defeat
    /// `--index-url` capture — without stripping it in pass 1, `"\u{feff}--index-url"` fails
    /// the `starts_with('-')` check and the whole declaration is silently skipped.
    #[test]
    fn test_index_url_after_bom_on_first_line_still_captured() {
        let content = "\u{feff}--index-url https://pypi.mycorp.example/simple\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. },
            "BOM must not defeat --index-url capture, got {:?}",
            result.dependencies[0].source
        );
    }

    /// Validator finding S2: a multi-option line must not let a later option's token(s) leak
    /// into the earlier option's captured value — `extract_option_target` must bound the
    /// value to the current token only, not the rest of the line. Tested directly against
    /// `extract_option_target`, since the parsed-config-level chain key is an opaque hash
    /// that can't itself distinguish a clean value from a mangled one.
    #[test]
    fn test_extract_option_target_space_separated_stops_at_next_option() {
        let text =
            "--index-url https://pypi.mycorp.example/simple --trusted-host pypi.mycorp.example";
        let (target, _offset) = extract_option_target("--index-url", text).unwrap();
        assert_eq!(target, "https://pypi.mycorp.example/simple");
    }

    /// Same bug (S2), `--opt=value` equals-spelling with a trailing option on the same line.
    #[test]
    fn test_extract_option_target_equals_separated_stops_at_next_option() {
        let text =
            "--index-url=https://pypi.mycorp.example/simple --trusted-host pypi.mycorp.example";
        let first_token = text.split_whitespace().next().unwrap();
        let (target, _offset) = extract_option_target(first_token, text).unwrap();
        assert_eq!(target, "https://pypi.mycorp.example/simple");
    }

    /// End-to-end confirmation that the fix actually reaches `PypiIndexConfig`: a chain built
    /// from a multi-option line resolves via a clean single-hop URL, not a policy-rejected
    /// mangled one (the mangled form, once percent-encoded, is a different — and differently
    /// classified — URL, so this would fail closed to `CustomRegistry` if the bug regressed).
    #[test]
    fn test_index_url_multi_option_line_does_not_swallow_trailing_options() {
        let content = "--index-url https://pypi.mycorp.example/simple --trusted-host pypi.mycorp.example\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. },
            "a mangled URL would still validate as *some* URL but registers a different \
             chain than the clean one — got {:?}",
            result.dependencies[0].source
        );
    }

    /// Same bug (S2), `--extra-index-url=<url>` equals-spelling with a trailing option on the
    /// same line.
    #[test]
    fn test_extra_index_url_equals_multi_option_line_does_not_swallow_trailing_options() {
        let content = "--extra-index-url=https://extra.example/simple --trusted-host extra.example\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    /// T012 test gap #12: `--extra-index-url=<url>` equals-spelling is captured identically
    /// to the space-separated form (only `--index-url=` was previously covered).
    #[test]
    fn test_extra_index_url_equals_spelling() {
        let content = "--extra-index-url=https://extra.example/simple\nrequests==2.31.0\n";
        let result = parse_with_policy(content, &all_policy());
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    /// Regression for #673: fuzzing `PypiParser::parse_requirements` found `pep508_rs`
    /// 0.9.2 itself panics (rather than returning its own `Err`) on a package name ending
    /// in `-` (e.g. `"D-"`) — a malformed-but-tokenizable name its internal
    /// `PackageName` re-validation doesn't expect to fail. Must degrade to skipping the
    /// line, not crash the request path.
    ///
    /// Originally this exercised the `catch_unwind` backstop directly (before the #673 S4
    /// pre-validation existed). Since S4 landed, `"D-"` is rejected by
    /// `looks_like_valid_pep508_name` before `Requirement::from_str`/`catch_unwind` are ever
    /// reached — `catch_unwind` itself is now covered by
    /// `test_pep508_rs_panic_on_malformed_extra_name_is_caught` below instead. This test
    /// still guards the same end-to-end outcome (a malformed name never panics the parser),
    /// just via the pre-check rather than the backstop.
    #[test]
    fn test_malformed_package_name_rejected_by_pep508_precheck() {
        let result = parse("D-\n");
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_pep508_rs_panic_on_malformed_extra_name_is_caught() {
        // #673: a second, distinct `pep508_rs` 0.9.2 panic found by fuzzing (same bug
        // class as `test_pep508_rs_panic_on_malformed_name_is_caught`, but in
        // `ExtraName` re-validation rather than `PackageName`) — an extras entry like
        // `1A.` (starts with a digit, ends with `.`) panics `pep508_rs::lib.rs:658`.
        // The package-name pre-check (#673 S4) does not cover extras syntax, so this
        // relies on the `catch_unwind` backstop, which is confirmed here to still work.
        let result = parse("0m[1A.]\n");
        assert!(result.dependencies.is_empty());
    }

    /// Regression for #1228 M3: a `requirements.txt` line whose leading name token *is* valid
    /// (so it isn't intercepted by the pip option-line dash-check, unlike the
    /// `-mypkg @ https://...` shape covered in `pyproject.rs`'s tests) but that still fails
    /// `Requirement::from_str` later (an unterminated `[extras` clause here) must not leak the
    /// credential embedded in the raw `pep508_rs` error's `Display` via the generic
    /// `Err(e) => tracing::debug!(...)` branch.
    #[test]
    fn test_parse_failure_redacts_credential_embedded_in_pep508_error_display() {
        let log = deps_core::test_util::capture_tracing_output_at(tracing::Level::DEBUG, || {
            let result = parse(
                "mypkg[ @ https://svcacct:ghp_SUPERSECRETTOKEN123@pypi.internal.corp/simple/mypkg-1.0.tar.gz\n",
            );
            assert!(result.dependencies.is_empty());
        });
        assert!(
            !log.contains("ghp_SUPERSECRETTOKEN123") && !log.contains("svcacct"),
            "credential embedded in the pep508_rs error's Display must not survive: {log:?}"
        );
        assert!(
            log.contains("invalid PEP 508 syntax"),
            "the DEBUG line should still say why parsing failed: {log:?}"
        );
    }

    /// Regression for #1228, critic round 2: a credential-free malformed `requirements.txt`
    /// line must still get a real reason in the log, not have it masked to `***` by a
    /// URL-credential redactor mistakenly applied to prose that never had a credential in it.
    #[test]
    fn test_credential_free_parse_failure_still_reports_a_useful_reason() {
        let log = deps_core::test_util::capture_tracing_output_at(tracing::Level::DEBUG, || {
            let result = parse("otherpkg >=< 2.0\n");
            assert!(result.dependencies.is_empty());
        });
        assert!(
            log.contains("invalid PEP 508 syntax"),
            "a credential-free malformed requirement must still get a real reason: {log:?}"
        );
        assert!(
            !log.contains("***"),
            "there is nothing here to redact: {log:?}"
        );
    }

    deps_core::debug_redaction_conformance!(
        test_requirement_ref_debug_redacts_credentials,
        1,
        RequirementRef {
            range: deps_core::position::Range::default(),
            target: deps_core::conformance::CREDENTIAL_PROBE_URL.to_string(),
        },
    );

    #[test]
    fn test_unparsable_requirement_line_is_reported() {
        let result = parse("requests==1.0\nflask>=\nvendor/dir\n${PKG}\n");

        let keys: Vec<_> = deps_core::ParseResult::invalid_declarations(&result)
            .into_iter()
            .map(|occurrence| (occurrence.key, occurrence.range.start.line))
            .collect();
        assert_eq!(keys, [("flask".to_owned(), 1)]);
    }

    #[test]
    fn test_current_and_parent_directory_forms_are_nameless_not_invalid() {
        let result = parse(
            "requests==1.0\n..\n.[dev]\n..[a,b]\n.[dev] ; python_version >= \"3.9\"\n. ; sys_platform == \"linux\"\n",
        );

        assert!(deps_core::ParseResult::invalid_declarations(&result).is_empty());
    }

    /// #2283: invalid requirement lines at the cap must not displace a valid dependency.
    #[test]
    fn test_invalid_requirements_at_cap_do_not_displace_dependency() {
        let mut content = "bad==\n".repeat(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
        content.push_str("pkg>=1.0\n");

        let result = parse(&content);

        assert_eq!(deps_core::ParseResult::dependencies(&result).len(), 1);
        assert_eq!(
            deps_core::ParseResult::invalid_declarations(&result).len(),
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        );
    }
}
