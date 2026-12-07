//! Version comparison utilities for Ruby gems.
//!
//! Provides version comparison and requirement matching for Bundler ecosystem,
//! ported directly from RubyGems' own `Gem::Version#<=>`,
//! `Gem::Version#canonical_segments`, `#release`, and `#bump` so that
//! ordering and `~>` requirement matching match `Gem::Version`/
//! `Gem::Requirement` exactly, including prerelease-vs-prerelease
//! tie-breaking and pessimistic-operator ceiling rules (#323, #327).
//!
//! `canonical_segments` itself is a literal string-level port of RubyGems' two
//! `canonical_segments` regexes (see `strip_trailing_padding`/`strip_padding_before_tag`)
//! rather than a token-level re-derivation of the same reduction, since a token-level
//! re-derivation had twice previously diverged from Ruby's actual algorithm on narrow
//! shapes it didn't happen to consider (#331).

use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::Regex;

/// A single alternating digit/letter run extracted from a version string.
///
/// Mirrors the segments produced by `Gem::Version#segments`
/// (`version.scan(/[0-9]+|[a-z]+/i)`): a numeric run is kept as its raw digit
/// string rather than parsed into a fixed-width integer, so an arbitrarily
/// long digit run (e.g. 20+ digits) is never silently dropped on overflow
/// (#327 M8).
#[derive(Clone, Debug)]
enum Token {
    /// A run of ASCII digits, compared as an arbitrary-precision
    /// non-negative integer via [`cmp_digits`].
    Numeric(String),
    /// A run of ASCII letters, compared case-sensitively like Ruby's default
    /// string `<=>`.
    Alpha(String),
}

impl PartialEq for Token {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => cmp_digits(a, b) == Ordering::Equal,
            (Self::Alpha(a), Self::Alpha(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Token {}

/// Whether every character of a digit run is `0`.
fn is_zero_digits(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

/// Compares two non-negative digit strings as arbitrary-precision integers.
///
/// Leading zeros are stripped first, so the comparison never overflows a
/// fixed-width type regardless of how many digits either run has (#327 M8).
fn cmp_digits(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Tokenizes `version` into alternating digit/letter runs, skipping
/// separators (`.`, `+`, ...).
///
/// A literal `-` is first rewritten to `.pre.`, mirroring
/// `Gem::Version#initialize`'s `@version.gsub!("-", ".pre.")` — RubyGems
/// treats a hyphenated suffix as an implicit `pre` segment, so `1.0.0-1`
/// tokenizes identically to `1.0.0.pre.1` and sorts as a prerelease of
/// `1.0.0` rather than above it (#327 M7).
///
/// RubyGems' own prerelease tags can be dot-separated (`3.7.0.pre1`) or
/// glued directly onto the preceding numeric segment (`0.2.19b1`) —
/// scanning the whole string instead of splitting on `.` first handles both
/// shapes uniformly (#323).
// `start`/`i` are byte offsets from a single-pass ASCII digit/alpha scan, so every run
// boundary always sits at a char boundary.
// `bytes[i]` is guarded by the `i < bytes.len()` loop condition.
fn tokenize(version: &str) -> Vec<Token> {
    let normalized = version.replace('-', ".pre.");
    let bytes = normalized.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if bytes.get(i).is_some_and(u8::is_ascii_digit) {
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            #[expect(
                clippy::string_slice,
                reason = "`i` is below `len` and only advances over ASCII bytes"
            )]
            tokens.push(Token::Numeric(normalized[start..i].to_string()));
        } else if bytes.get(i).is_some_and(u8::is_ascii_alphabetic) {
            while bytes.get(i).is_some_and(u8::is_ascii_alphabetic) {
                i += 1;
            }
            #[expect(
                clippy::string_slice,
                reason = "`i` is below `len` and only advances over ASCII bytes"
            )]
            tokens.push(Token::Alpha(normalized[start..i].to_string()));
        } else {
            i += 1;
        }
    }
    tokens
}

/// Strips a trailing run of `.`/`0` bytes that is itself preceded by a letter or a literal
/// `.`, mirroring RubyGems' `Gem::Version#canonical_segments` regex
/// `/(?<=[a-zA-Z.])[.0]+\z/` — e.g. `"1.0.0"` -> `"1."` (dropping the redundant trailing
/// zero segments; the leftover `.` is inert, `tokenize` ignores it).
///
/// Rust's `regex` crate has no lookbehind, so this walks byte positions directly instead of
/// porting the pattern as a literal `Regex`: it finds the smallest index `i` such that the
/// byte before `i` is a letter or `.` and every byte from `i` onward is `.`/`0`, matching
/// Ruby's leftmost-match semantics for an anchored-at-end pattern.
///
/// The "every byte from `i` onward is `.`/`0`" test is precomputed once as `run_start` (the
/// position right after the last non-`.`/`0` byte) rather than rescanned per candidate `i` —
/// `bytes[i..].all(|b| b == b'.' || b == b'0')` holds iff `i >= run_start`, so this is O(n)
/// total instead of O(n^2) on adversarial input (#1472).
// `i` is a byte offset from a single-pass ASCII scan, always a char boundary; `i` ranges
// `1..bytes.len()` from the loop.
fn strip_trailing_padding(version: &str) -> &str {
    let bytes = version.as_bytes();
    let run_start = bytes
        .iter()
        .rposition(|&b| b != b'.' && b != b'0')
        .map_or(0, |p| p + 1);
    for i in run_start.max(1)..bytes.len() {
        #[expect(
            clippy::indexing_slicing,
            reason = "`1 <= i < len` and `i` follows an ASCII byte, so it is a char boundary"
        )]
        let prev = bytes[i - 1];
        if prev.is_ascii_alphabetic() || prev == b'.' {
            #[expect(
                clippy::string_slice,
                reason = "`i` follows an ASCII byte, so it is a char boundary"
            )]
            let head = &version[..i];
            return head;
        }
    }
    version
}

#[cfg(test)]
/// Pre-#1472 reference implementation, kept only for the oracle-equivalence test.
fn strip_trailing_padding_reference(version: &str) -> &str {
    let bytes = version.as_bytes();
    for i in 1..bytes.len() {
        let prev = bytes[i - 1];
        if (prev.is_ascii_alphabetic() || prev == b'.')
            && bytes[i..].iter().all(|&b| b == b'.' || b == b'0')
        {
            #[expect(
                clippy::string_slice,
                reason = "`i` follows an ASCII byte, so it is a char boundary"
            )]
            let head = &version[..i];
            return head;
        }
    }
    version
}

/// Strips a run of `.`/`0` bytes anchored at the string start or right after a `.`, and
/// immediately followed by a letter, mirroring RubyGems' `Gem::Version#canonical_segments`
/// regex `/(?<=\.|\A)[0.]+(?=[a-zA-Z])/` — applied only to prerelease versions (those
/// containing a letter), and only the leftmost such run (Ruby uses `sub!`, not `gsub!`, so a
/// second zero-padding run elsewhere in the string is left untouched). E.g.
/// `"1.pre.0.beta1"` -> `"1.pre.beta1"`, so a padding zero segment right before a prerelease
/// tag does not become its own token (#331).
///
/// The run end is cached in `run_end` instead of rescanned via `take_while` at every
/// candidate `i`: within the same contiguous `.`/`0` run, `take_while` from any `i` in that
/// run stops at the same end position, so it is computed once per run rather than once per
/// `i`, making each byte scanned once overall instead of O(n^2) on adversarial input (#1472).
// `i`/`run_end` are byte offsets from a single-pass ASCII scan, always char boundaries; `i`
// ranges `0..bytes.len()` from the loop.
fn strip_padding_before_tag(version: &str) -> String {
    let bytes = version.as_bytes();
    let mut run_end = 0;
    for i in 0..bytes.len() {
        #[expect(
            clippy::indexing_slicing,
            reason = "`i - 1` is evaluated only when `i > 0`, and `i < len`"
        )]
        let follows_non_dot = i > 0 && bytes[i - 1] != b'.';
        if follows_non_dot {
            continue;
        }
        if !matches!(bytes.get(i), Some(b'.' | b'0')) {
            continue;
        }
        if i >= run_end {
            #[expect(clippy::indexing_slicing, reason = "`i < len` by the loop range")]
            let rest = &bytes[i..];
            run_end = i + rest
                .iter()
                .take_while(|b| **b == b'.' || **b == b'0')
                .count();
        }
        if bytes.get(run_end).is_some_and(u8::is_ascii_alphabetic) {
            #[expect(
                clippy::string_slice,
                reason = "`i` and the run end border ASCII bytes, so they are char boundaries"
            )]
            let (head, tail) = (&version[..i], &version[run_end..]);
            return format!("{head}{tail}");
        }
    }
    version.to_string()
}

#[cfg(test)]
/// Pre-#1472 reference implementation, kept only for the oracle-equivalence test.
fn strip_padding_before_tag_reference(version: &str) -> String {
    let bytes = version.as_bytes();
    for i in 0..bytes.len() {
        let follows_non_dot = i > 0 && bytes[i - 1] != b'.';
        if follows_non_dot {
            continue;
        }
        if !matches!(bytes.get(i), Some(b'.' | b'0')) {
            continue;
        }
        let end = i + bytes[i..]
            .iter()
            .take_while(|b| **b == b'.' || **b == b'0')
            .count();
        if bytes.get(end).is_some_and(u8::is_ascii_alphabetic) {
            #[expect(
                clippy::string_slice,
                reason = "`i` and the run end border ASCII bytes, so they are char boundaries"
            )]
            let (head, tail) = (&version[..i], &version[end..]);
            return format!("{head}{tail}");
        }
    }
    version.to_string()
}

/// Canonicalizes `version` into its string form for comparison, following RubyGems'
/// `Gem::Version#canonical_segments` two-regex algorithm (see
/// `strip_trailing_padding`/`strip_padding_before_tag`): the string is first trimmed and a
/// hyphen expands to `.pre.` (mirroring `Gem::Version#initialize`'s `strip` then
/// `gsub!("-", ".pre.")`), then redundant `.`/`0` padding is stripped from the end and, for
/// prerelease versions, from immediately before a tag. This makes `"1.2.3-0.beta1"` and
/// `"1.2.3-beta1"` canonicalize identically, matching Ruby's `canonical_segments` (#331)
/// rather than leaving the padding `0` as its own token the way tokenizing the raw string
/// would.
fn canonicalize(version: &str) -> String {
    let expanded = version.trim().replace('-', ".pre.");
    let trimmed = strip_trailing_padding(&expanded).to_string();
    if expanded.bytes().any(|b| b.is_ascii_alphabetic()) {
        strip_padding_before_tag(&trimmed)
    } else {
        trimmed
    }
}

/// Ports `Gem::Version#canonical_segments`, via the literal string-level port
/// `canonicalize` composed with `tokenize`.
fn canonical_segments(version: &str) -> Vec<Token> {
    tokenize(&canonicalize(version))
}

/// Compares two version strings, prerelease-aware.
///
/// Ports `Gem::Version#<=>` over the canonical segment lists produced by
/// `canonical_segments`: shared positions compare numerically or
/// alphabetically depending on token kind (an alpha segment always sorts
/// below a numeric one at the same position), and once one side runs out of
/// segments, the other side's first decisive trailing segment settles the
/// result — an extra alpha segment means that side is a prerelease of the
/// other (sorts lower), an extra nonzero numeric segment means it is more
/// precise (sorts higher), and trailing zero segments are equivalent to not
/// being there at all.
///
/// # Examples
///
/// ```
/// use deps_bundler::version::compare_versions;
/// use std::cmp::Ordering;
///
/// assert_eq!(compare_versions("1.0.1", "1.0.0"), Ordering::Greater);
/// assert_eq!(compare_versions("1.0.0", "1.0.0"), Ordering::Equal);
///
/// // A dot-notation prerelease tag sorts below its own base release.
/// assert_eq!(compare_versions("1.0.0", "1.0.0.pre1"), Ordering::Greater);
///
/// // RubyGems rewrites a hyphenated suffix as an implicit prerelease tag,
/// // so it sorts below the release too, not above it.
/// assert_eq!(compare_versions("1.0.0", "1.0.0-1"), Ordering::Greater);
/// ```
// `i < limit = lhs.len().min(rhs.len())`, and `limit <= len` on both sides.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let lhs = canonical_segments(a);
    let rhs = canonical_segments(b);

    if lhs == rhs {
        return Ordering::Equal;
    }

    let limit = lhs.len().min(rhs.len());
    for i in 0..limit {
        #[expect(
            clippy::indexing_slicing,
            reason = "`limit` is the shorter of both lengths"
        )]
        let ordering = match (&lhs[i], &rhs[i]) {
            (Token::Numeric(x), Token::Numeric(y)) => cmp_digits(x, y),
            (Token::Alpha(x), Token::Alpha(y)) => x.cmp(y),
            (Token::Alpha(_), Token::Numeric(_)) => Ordering::Less,
            (Token::Numeric(_), Token::Alpha(_)) => Ordering::Greater,
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }

    if lhs.len() <= rhs.len() {
        #[expect(
            clippy::indexing_slicing,
            reason = "`limit` is the shorter of both lengths"
        )]
        let extra = &rhs[limit..];
        for token in extra {
            match token {
                Token::Alpha(_) => return Ordering::Greater,
                Token::Numeric(n) if !is_zero_digits(n) => return Ordering::Less,
                _ => {}
            }
        }
    } else {
        #[expect(
            clippy::indexing_slicing,
            reason = "`limit` is the shorter of both lengths"
        )]
        let extra = &lhs[limit..];
        for token in extra {
            match token {
                Token::Alpha(_) => return Ordering::Less,
                Token::Numeric(n) if !is_zero_digits(n) => return Ordering::Greater,
                _ => {}
            }
        }
    }
    Ordering::Equal
}

/// Checks if a version matches the given requirement.
///
/// A Bundler `gem` call may declare more than one comma-separated constraint (`gem "rails",
/// ">= 5.0", "< 6.0"`), which `deps-bundler`'s parser joins into a single `", "`-separated
/// [`crate::types::BundlerDependency::version_req`] string (#1366) — mirroring RubyGems'
/// `Gem::Requirement`, which is satisfied only when *every* declared constraint matches. Splits
/// on every top-level comma and ANDs each part, rather than parsing the whole string in one
/// pass: a version string never contains a comma, so splitting is unambiguous, and this keeps
/// the single-constraint fast path (the overwhelming common case) untouched below.
///
/// Iterates instead of recursing once per comma so that an adversarial requirement with a very
/// large number of comma-separated constraints cannot stack-overflow a debug build (#1472 LOW):
/// each split part is trimmed independently, matching the prior recursive trim-per-call
/// behavior exactly, and an empty part (e.g. a trailing comma) still fails closed via the same
/// final `is_valid_rubygems_version` check.
pub fn version_matches_requirement(version: &str, requirement: &str) -> bool {
    constraints(requirement).all(|c| c.admits(version))
}

/// Fix-cycle (#1571): whether one of `requirement`'s comma-separated constraints is a `!=` term
/// that individually bans exactly `version`.
///
/// The intensional signal [`deps_core::lsp_helpers::RequirementMatcher::explicitly_excludes`]
/// needs, since scanning `available` for "does something newer also match" cannot distinguish a
/// `!=`-punched hole from a fallback that legitimately exceeds the requirement's ceiling. Shares
/// `Constraint::parse` with [`version_matches_requirement`], scoped to only the `!=` operator.
pub fn version_explicitly_excluded_by_requirement(version: &str, requirement: &str) -> bool {
    constraints(requirement).any(|c| c.explicitly_excludes(version))
}

/// A single parsed comma-separated constraint from a Bundler requirement string.
///
/// Parsing each part once into this exhaustive enum, rather than re-sniffing the operator
/// prefix independently per caller, is what closed the #1589 bug class (two functions parsing
/// the same grammar differently).
///
/// This stays a local, `deps-bundler`-only type rather than a `deps-core` generic tree-walker
/// (#1597): Bundler's grammar is a flat, comma-AND-only list with no `||`, no recursion, and no
/// `v`-prefix/`@stability`-flag normalization, unlike Composer's recursive OR/AND grammar
/// (`RequirementLeaf`, PR #1596 — itself kept private to `deps-composer`), so a shared walker
/// abstraction would be premature ceremony over what is really just a single per-part parse.
#[derive(Clone, Copy, Debug)]
enum Constraint<'a> {
    /// `*` — matches any version.
    Any,
    /// `~> x` — pessimistic version constraint.
    Pessimistic(&'a str),
    /// `>= x`
    GreaterOrEqual(&'a str),
    /// `> x`
    Greater(&'a str),
    /// `<= x`
    LessOrEqual(&'a str),
    /// `< x`
    Less(&'a str),
    /// `!= x` — stores the whole trimmed part, `!=` prefix included, rather than an already-
    /// extracted operand: [`Self::admits`] and [`Self::explicitly_excludes`] each apply their own
    /// pre-refactor operand-extraction convention (`trim_start_matches` vs. a single
    /// `strip_prefix`) at use time, since the two conventions disagree on a malformed
    /// doubled-operator input (`!=!=x`) and #1597 must not change either function's existing
    /// behavior on it (impl-critic finding M1).
    NotEqual(&'a str),
    /// `= x`, or a bare version — RubyGems compiles a bare requirement to `=` (#345).
    Exact(&'a str),
}

impl<'a> Constraint<'a> {
    /// Parses a single, non-comma-separated constraint, mirroring RubyGems' own operator
    /// dispatch order (`*`, `~>`, `>=`, `>`, `<=`, `<`, `!=`, `=`, then bare).
    fn parse(part: &'a str) -> Self {
        let req = part.trim();

        if req == "*" {
            return Self::Any;
        }

        if req.starts_with("~>") {
            return Self::Pessimistic(req.trim_start_matches("~>").trim());
        }

        if req.starts_with(">=") {
            return Self::GreaterOrEqual(req.trim_start_matches(">=").trim());
        }

        if req.starts_with('>') && !req.starts_with(">=") {
            return Self::Greater(req.trim_start_matches('>').trim());
        }

        if req.starts_with("<=") {
            return Self::LessOrEqual(req.trim_start_matches("<=").trim());
        }

        if req.starts_with('<') && !req.starts_with("<=") {
            return Self::Less(req.trim_start_matches('<').trim());
        }

        if req.starts_with("!=") {
            return Self::NotEqual(req);
        }

        if let Some(req_ver) = req.strip_prefix('=') {
            return Self::Exact(req_ver.trim());
        }

        // A bare requirement compiles to `=` in RubyGems (#345), so it shares that variant's
        // canonical equality and malformed-operand rejection, not a raw string/prefix match.
        Self::Exact(req)
    }

    /// Whether `version` is admitted by this single constraint — the per-part check
    /// [`version_matches_requirement`] ANDs across every comma-separated part.
    fn admits(&self, version: &str) -> bool {
        match *self {
            Self::Any => true,
            Self::Pessimistic(req_ver) => matches_pessimistic(version, req_ver),
            Self::GreaterOrEqual(req_ver) => compare_versions(version, req_ver) != Ordering::Less,
            Self::Greater(req_ver) => compare_versions(version, req_ver) == Ordering::Greater,
            Self::LessOrEqual(req_ver) => compare_versions(version, req_ver) != Ordering::Greater,
            Self::Less(req_ver) => compare_versions(version, req_ver) == Ordering::Less,
            // Pre-refactor `version_matches_requirement`'s own extraction: `trim_start_matches`
            // strips every leading `!=` run, not just one (matters only for malformed doubled
            // input like `!=!=x` — see the variant's doc).
            Self::NotEqual(req) => {
                let req_ver = req.trim_start_matches("!=").trim();
                compare_versions(version, req_ver) != Ordering::Equal
            }
            // `compare_versions` skips bytes outside its token alphabet, so a malformed operand
            // like `= 1.0.0!!!` must be rejected via `is_valid_rubygems_version` first, or it
            // would silently match `1.0.0` where RubyGems raises `BadRequirementError` (#345 M1).
            Self::Exact(req_ver) => {
                is_valid_rubygems_version(req_ver)
                    && compare_versions(version, req_ver) == Ordering::Equal
            }
        }
    }

    /// Whether this constraint is a `!=` term that individually bans exactly `version` — the
    /// per-part check [`version_explicitly_excluded_by_requirement`] ORs across every
    /// comma-separated part.
    ///
    /// Pre-refactor `version_explicitly_excluded_by_requirement`'s own extraction: a single
    /// `strip_prefix("!=")`, not a `trim_start_matches` loop — see [`Self::NotEqual`]'s doc.
    fn explicitly_excludes(&self, version: &str) -> bool {
        let Self::NotEqual(req) = self else {
            return false;
        };
        req.strip_prefix("!=")
            .is_some_and(|req_ver| compare_versions(version, req_ver.trim()) == Ordering::Equal)
    }
}

/// Splits a Bundler requirement string on its top-level commas and parses each part once — the
/// single split/parse point [`version_matches_requirement`] and
/// [`version_explicitly_excluded_by_requirement`] both build on.
fn constraints(requirement: &str) -> impl Iterator<Item = Constraint<'_>> {
    requirement.trim().split(',').map(Constraint::parse)
}

/// Joins a token slice back into a dot-separated version string.
fn join_tokens(tokens: &[Token]) -> String {
    tokens
        .iter()
        .map(|t| match t {
            Token::Numeric(s) | Token::Alpha(s) => s.as_str(),
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Increments a non-negative decimal digit string by one.
///
/// Works on the raw digit string rather than a fixed-width integer, so an
/// arbitrarily long digit run increments correctly instead of overflowing
/// (#327 C3 — the same silent-drop failure class M8 removed from the
/// tokenizer, previously reintroduced here via `parse::<u64>()`).
// `i` is decremented only after the `i == 0` break, so `i < bytes.len()`. Every byte
// written is an ASCII digit and the input was an ASCII digit run, so the buffer is always
// valid UTF-8.
#[expect(
    clippy::expect_used,
    reason = "digits are ASCII, so the buffer is valid UTF-8"
)]
fn increment_digits(digits: &str) -> String {
    let mut bytes = digits.as_bytes().to_vec();
    let mut i = bytes.len();
    loop {
        if i == 0 {
            bytes.insert(0, b'1');
            break;
        }
        i -= 1;
        #[expect(
            clippy::indexing_slicing,
            reason = "`i` was decremented from at most `len`"
        )]
        let digit = &mut bytes[i];
        if *digit == b'9' {
            *digit = b'0';
        } else {
            *digit += 1;
            break;
        }
    }
    String::from_utf8(bytes).expect("incrementing ASCII digits stays valid UTF-8")
}

/// Ports `Gem::Version#release`: the numeric prefix before the first
/// prerelease tag, as a dot-joined string. A version with no prerelease tag
/// is returned unchanged (re-joined from its own tokens).
// `end` comes from `position(..).unwrap_or(tokens.len())`, so `end <= tokens.len()`.
fn release_string(version: &str) -> String {
    let tokens = tokenize(version);
    let end = tokens
        .iter()
        .position(|t| matches!(t, Token::Alpha(_)))
        .unwrap_or(tokens.len());
    #[expect(
        clippy::indexing_slicing,
        reason = "`end` is a `position` result or `len`"
    )]
    join_tokens(&tokens[..end])
}

/// Ports `Gem::Version#bump`: the exclusive upper bound for a `~>`
/// requirement, as a dot-joined string.
///
/// Truncates at the first prerelease tag (same as [`release_string`]), drops
/// one more trailing segment if more than one remains, then increments the
/// new last segment — e.g. `bump_string("3.7.0")` is `"3.8"` and
/// `bump_string("3.7")` is `"4"`. Returns `None` only if the requirement has
/// no numeric segment to increment at all (a malformed requirement).
// `end` comes from `position(..).unwrap_or(tokens.len())`, so `end <= tokens.len()`.
fn bump_string(requirement: &str) -> Option<String> {
    let tokens = tokenize(requirement);
    let end = tokens
        .iter()
        .position(|t| matches!(t, Token::Alpha(_)))
        .unwrap_or(tokens.len());
    #[expect(
        clippy::indexing_slicing,
        reason = "`end` is a `position` result or `len`"
    )]
    let mut segments = tokens[..end].to_vec();
    if segments.len() > 1 {
        segments.pop();
    }
    match segments.last_mut()? {
        Token::Numeric(s) => *s = increment_digits(s),
        Token::Alpha(_) => unreachable!("segments before the first alpha token contain no alpha"),
    }
    Some(join_tokens(&segments))
}

/// Matches RubyGems' `Gem::Version::VERSION_PATTERN`
/// (`[0-9]+(?>\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?`, confirmed against a live
/// RubyGems install rather than the packaged source alone): a leading digit run, followed by
/// zero or more dot-separated alphanumeric segments, with an optional hyphenated suffix that
/// may itself have any number of further dot-separated segments.
// Compile-time-constant pattern; a malformed literal is a build-visible programmer error,
// not attacker-influenceable input.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RUBYGEMS_VERSION_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
        .expect("Invalid regex")
});

/// Checks whether `version` (the operand of a comparison operator in a Bundler requirement)
/// is a syntactically valid RubyGems version, per `Gem::Version::VERSION_PATTERN`.
///
/// Not `Gem::Version.correct?`, which additionally accepts an empty or whitespace-only
/// operand that `Gem::Requirement` itself rejects for every operator this gates. A malformed
/// operand (e.g. `~> abc`, `< abc`, a bare `~>` with nothing after it) would
/// otherwise make the corresponding comparison in [`version_matches_requirement`] evaluate
/// `false` against every candidate, producing a misleading "no version satisfies
/// requirement" diagnostic instead of flagging the requirement itself as invalid (#332).
pub fn is_valid_rubygems_version(version: &str) -> bool {
    RUBYGEMS_VERSION_PATTERN.is_match(version.trim())
}

/// Checks if a version matches a pessimistic requirement (`~>`).
///
/// Ports RubyGems' own pessimistic-operator check
/// (`Gem::Requirement::OPS["~>"]`): `version >= requirement` and
/// `version.release < requirement.bump`, via [`release_string`] and
/// [`bump_string`] — e.g. `~> 3.7.0` is `>= 3.7.0, < 3.8`, and `~> 3.7` is
/// `>= 3.7, < 4`.
///
/// Comparing against the version's *release* (not the raw version) means a
/// prerelease of the ceiling correctly falls outside the range — e.g.
/// `3.8.0.pre1` does not satisfy `~> 3.7.0`, since its release `3.8.0` is
/// not less than the ceiling `3.8` (#327 C1). Building the ceiling via
/// [`bump_string`] instead of bumping a dot-separated substring means a
/// requirement with its own prerelease tag bumps correctly instead of
/// ignoring the tag or silently matching nothing (#327 C2).
fn matches_pessimistic(version: &str, requirement: &str) -> bool {
    if compare_versions(version, requirement) == Ordering::Less {
        return false;
    }

    let Some(ceiling) = bump_string(requirement) else {
        return false;
    };

    compare_versions(&release_string(version), &ceiling) == Ordering::Less
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_versions() {
        assert_eq!(compare_versions("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.1", "1.0.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(compare_versions("2.0.0", "1.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0", "1.0.0"), Ordering::Equal);
    }

    #[test]
    fn test_compare_versions_dot_notation_prerelease() {
        // Regression test for #323: a non-numeric trailing segment (RubyGems'
        // dot-notation prerelease tag) must not be silently dropped and tie
        // with the base release.
        assert_eq!(compare_versions("3.7.0", "3.7.0.pre1"), Ordering::Greater);
        assert_eq!(compare_versions("3.7.0.pre1", "3.7.0"), Ordering::Less);
        assert_ne!(compare_versions("3.7.0", "3.7.0.pre1"), Ordering::Equal);

        assert_eq!(compare_versions("3.7.0", "3.7.0.pre2"), Ordering::Greater);
        assert_ne!(compare_versions("3.7.0", "3.7.0.pre2"), Ordering::Equal);

        // pre1 and pre2 must not tie with each other either.
        assert_eq!(compare_versions("3.7.0.pre1", "3.7.0.pre2"), Ordering::Less);
        assert_ne!(
            compare_versions("3.7.0.pre1", "3.7.0.pre2"),
            Ordering::Equal
        );
    }

    #[test]
    fn test_compare_versions_multi_digit_prerelease_ordinal() {
        // Regression test for critic finding S1: a lexicographic tie-break
        // mis-orders multi-digit ordinals ("beta10" < "beta2" as strings).
        // RubyGems compares the numeric run itself, so beta10 > beta2.
        assert_eq!(
            compare_versions("4.0.0.beta10", "4.0.0.beta2"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("4.0.0.beta2", "4.0.0.beta10"),
            Ordering::Less
        );
        assert_eq!(compare_versions("2.0.0.a10", "2.0.0.a9"), Ordering::Greater);
        assert_eq!(
            compare_versions("3.0.0.pre.beta10", "3.0.0.pre.beta2"),
            Ordering::Greater
        );
    }

    #[test]
    fn test_compare_versions_glued_prerelease_tag() {
        // Regression test for critic finding S2: a prerelease tag glued
        // directly onto the trailing numeric segment (no separating dot)
        // must not be silently dropped and tie with the base release.
        assert_eq!(compare_versions("0.2.19", "0.2.19b1"), Ordering::Greater);
        assert_eq!(compare_versions("0.2.19b1", "0.2.19"), Ordering::Less);
        assert_ne!(compare_versions("0.2.19", "0.2.19b1"), Ordering::Equal);

        assert_eq!(compare_versions("0.2.19b1", "0.2.19b2"), Ordering::Less);
        assert_ne!(compare_versions("0.2.19b1", "0.2.19b2"), Ordering::Equal);

        assert_eq!(
            compare_versions("0.11.0pre220", "0.11.0pre229"),
            Ordering::Less
        );

        // Hyphenated tag (not dot- or glue-separated) must also not tie.
        assert_eq!(compare_versions("1.0.0", "1.0.0-beta"), Ordering::Greater);
        assert_ne!(compare_versions("1.0.0", "1.0.0-beta"), Ordering::Equal);
    }

    #[test]
    fn test_compare_versions_trailing_zero_before_prerelease_tag() {
        // Regression test for #327 M6: a padded, position-by-position
        // compare gets this backwards (treats an implicit zero segment as
        // outranking the other side's tag). RubyGems collapses the zero
        // segment(s) immediately before the first prerelease tag, so this
        // reduces to comparing "beta" against "pre" directly, and
        // "beta" < "pre" alphabetically.
        assert_eq!(compare_versions("3.0.0.beta", "3.0.pre"), Ordering::Less);
        assert_eq!(compare_versions("3.0.pre", "3.0.0.beta"), Ordering::Greater);
        assert_ne!(compare_versions("3.0.0.beta", "3.0.pre"), Ordering::Equal);
    }

    #[test]
    fn test_compare_versions_zero_padded_prerelease_tag_run() {
        // Regression test for #331: a version with two prerelease tag runs separated by a
        // zero segment (RubyGems internally expands "1.2.3-0.beta1" to
        // "1.2.3.pre.0.beta1") must canonicalize identically to the same version without the
        // padding zero — RubyGems' actual `canonical_segments` regexes only strip a zero run
        // immediately before the *first* alpha segment ("pre" here), not before a later one
        // ("beta"), so a token-level re-derivation of "drop zeros before the first alpha"
        // (as opposed to this literal string-level port) leaves the "0" as its own segment
        // and wrongly ranks it above the version without it.
        assert_eq!(
            compare_versions("1.2.3-0.beta1", "1.2.3-beta1"),
            Ordering::Equal
        );
        assert_eq!(
            compare_versions("1.2.3-beta1", "1.2.3-0.beta1"),
            Ordering::Equal
        );
        assert_ne!(
            compare_versions("1.2.3-0.beta1", "1.2.3-beta1"),
            Ordering::Greater
        );
    }

    #[test]
    fn test_strip_padding_before_tag_single_match_only() {
        // Pinning test: RubyGems' second canonical_segments regex uses `sub!`, not `gsub!`,
        // so only the leftmost zero-padding run before a tag is stripped — a second
        // zero-padding run before a later tag survives untouched. Confirmed correct against
        // real RubyGems (critic #331 differential testing, 0/344k mismatches), not a bug.
        assert_eq!(strip_padding_before_tag("1.0.pre.0.beta"), "1.pre.0.beta");
    }

    #[test]
    fn test_compare_versions_hyphen_is_implicit_pre() {
        // Regression test for #327 M7: RubyGems rewrites "1.0.0-1" to
        // "1.0.0.pre.1" internally, so it must sort as a prerelease of
        // "1.0.0" (below it), not above it as a naive numeric-outranks-alpha
        // compare against a bare hyphen-skipped "1" would produce.
        assert_eq!(compare_versions("1.0.0-1", "1.0.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0", "1.0.0-1"), Ordering::Greater);
        assert_ne!(compare_versions("1.0.0-1", "1.0.0"), Ordering::Equal);
    }

    #[test]
    fn test_compare_versions_oversized_digit_run() {
        // Regression test for #327 M8: a 20+ digit numeric segment must not
        // silently overflow a fixed-width parse and get dropped, which would
        // falsely tie it with a version lacking that segment entirely.
        let huge = "1.0.0.100000000000000000000";
        assert_ne!(compare_versions("1.0.0", huge), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0", huge), Ordering::Less);
        assert_eq!(compare_versions(huge, "1.0.0"), Ordering::Greater);

        // Arbitrary-precision ordering, not a fixed-width overflow: a
        // 21-digit run must outrank a 20-digit run regardless of the u64
        // range boundary sitting between them.
        assert_eq!(
            compare_versions("1.0.100000000000000000000", "1.0.99999999999999999999"),
            Ordering::Greater
        );
    }

    #[test]
    fn test_is_valid_rubygems_version() {
        // Regression test for #332: RubyGems' Gem::Version::VERSION_PATTERN.
        assert!(is_valid_rubygems_version("7.0"));
        assert!(is_valid_rubygems_version("1.0.5"));
        assert!(is_valid_rubygems_version("1.2.3.4.5.6.7.8.9.10.11"));
        assert!(is_valid_rubygems_version("1.0.0-beta"));
        assert!(is_valid_rubygems_version("1.0.0-beta.1"));

        // Regression test for critic finding S1: the hyphenated suffix's trailing group is
        // `*` (zero or more), not `?` (zero or one) — a multi-segment hyphenated prerelease
        // tag is valid RubyGems syntax and must not be rejected.
        assert!(is_valid_rubygems_version("1.0.0-beta.1.2"));
        assert!(is_valid_rubygems_version("1.0.0-beta.1.2.3"));
        assert!(is_valid_rubygems_version("1.0.0-a-b-c.d.e"));
        assert!(is_valid_rubygems_version("1.0.0-x.7.z.92"));

        // Malformed: no leading digit run, or nothing at all.
        assert!(!is_valid_rubygems_version("abc"));
        assert!(!is_valid_rubygems_version(""));
        assert!(!is_valid_rubygems_version("   "));
        assert!(!is_valid_rubygems_version(".1.0"));
    }

    #[test]
    fn test_matches_pessimistic() {
        // ~> 1.0 means >= 1.0, < 2.0
        assert!(matches_pessimistic("1.0.5", "1.0"));
        assert!(matches_pessimistic("1.0.0", "1.0"));
        assert!(matches_pessimistic("1.9.9", "1.0"));
        assert!(!matches_pessimistic("2.0.0", "1.0"));

        // ~> 1.0.5 means >= 1.0.5, < 1.1.0
        assert!(matches_pessimistic("1.0.5", "1.0.5"));
        assert!(matches_pessimistic("1.0.9", "1.0.5"));
        assert!(!matches_pessimistic("1.1.0", "1.0.5"));
        assert!(!matches_pessimistic("1.0.4", "1.0.5"));
    }

    #[test]
    fn test_matches_pessimistic_prerelease_below_floor() {
        // Regression test for #327 M1: matches_pessimistic used to compute
        // the last-segment comparison from the requirement's precision only,
        // silently dropping any version segment past that precision — so
        // "3.7.0.pre1" (a prerelease below 3.7.0) was wrongly treated as
        // satisfying "~> 3.7.0".
        assert!(!matches_pessimistic("3.7.0.pre1", "3.7.0"));
        assert!(!matches_pessimistic("3.7.0.pre1", "3.7"));
        assert!(matches_pessimistic("3.7.1", "3.7.0"));
    }

    #[test]
    fn test_matches_pessimistic_prerelease_above_ceiling() {
        // Regression test for critic finding C1: the ceiling comparison
        // used to run against the raw version instead of its release, so a
        // prerelease *of* the ceiling version wrongly satisfied the
        // requirement (RubyGems compares `version.release < requirement.bump`).
        assert!(!matches_pessimistic("3.8.0.pre1", "3.7.0"));
        assert!(!matches_pessimistic("4.0.0.beta1", "3.7"));
        assert!(!matches_pessimistic("2.0.0.rc1", "1.9"));
    }

    #[test]
    fn test_matches_pessimistic_requirement_with_prerelease_tag() {
        // Regression test for critic finding C2: the ceiling used to bump
        // the second-to-last dot-separated *string* part of the
        // requirement, ignoring any prerelease tag in the requirement
        // itself. Gem::Version#bump truncates at the requirement's own
        // first alpha segment before bumping, so a requirement tag must not
        // change the ceiling's precision or make the requirement
        // unsatisfiable.
        assert!(matches_pessimistic("1.5.0", "1.0.pre"));
        assert!(!matches_pessimistic("2.0.0", "1.0.pre"));

        assert!(matches_pessimistic("1.0.5", "1.0.0.rc1"));
        assert!(!matches_pessimistic("1.1.0", "1.0.0.rc1"));

        assert!(matches_pessimistic("0.1.2", "0.0.rc1"));
        assert!(!matches_pessimistic("1.0.0", "0.0.rc1"));

        // These used to match nothing at all: the requirement's second-to-last
        // *string* part ("b"/"pre") has no digit prefix, so the old
        // `parse::<u64>()` silently failed the whole match.
        assert!(matches_pessimistic("2.5.0", "2.b.1"));
        assert!(!matches_pessimistic("3.0.0", "2.b.1"));

        assert!(matches_pessimistic("1.5.0", "1.pre.2"));
        assert!(!matches_pessimistic("2.0.0", "1.pre.2"));
    }

    #[test]
    fn test_matches_pessimistic_oversized_digit_run() {
        // Regression test for critic finding C3: matches_pessimistic still
        // called parse::<u64>() to build the ceiling, reintroducing the
        // exact silent-drop-on-overflow bug M8 removed from the tokenizer —
        // a 20+ digit segment in the requirement made the whole match
        // silently fail instead of comparing on its real value.
        assert!(matches_pessimistic(
            "1.100000000000000000000.5",
            "1.100000000000000000000.0"
        ));
        assert!(matches_pessimistic(
            "18446744073709551615.0.1",
            "18446744073709551615.0.0"
        ));
    }

    #[test]
    fn test_version_matches_requirement() {
        assert!(version_matches_requirement("7.0.8", "~> 7.0"));
        assert!(version_matches_requirement("7.0.0", "~> 7.0"));
        assert!(!version_matches_requirement("8.0.0", "~> 7.0"));

        assert!(version_matches_requirement("1.5.0", ">= 1.1"));
        assert!(version_matches_requirement("1.1.0", ">= 1.1"));
        assert!(!version_matches_requirement("1.0.0", ">= 1.1"));

        assert!(version_matches_requirement("2.0.0", "> 1.0"));
        assert!(!version_matches_requirement("1.0.0", "> 1.0"));

        assert!(version_matches_requirement("1.0.0", "<= 1.0"));
        assert!(!version_matches_requirement("1.1.0", "<= 1.0"));

        assert!(version_matches_requirement("0.9.0", "< 1.0"));
        assert!(!version_matches_requirement("1.0.0", "< 1.0"));

        assert!(version_matches_requirement("1.0.0", "= 1.0.0"));
        assert!(!version_matches_requirement("1.0.1", "= 1.0.0"));

        assert!(version_matches_requirement("1.0.1", "!= 1.0.0"));
        assert!(!version_matches_requirement("1.0.0", "!= 1.0.0"));

        assert!(version_matches_requirement("1.0.0", "*"));
        assert!(version_matches_requirement("0.0.1", "*"));
        assert!(version_matches_requirement("99.99.99", "*"));
    }

    #[test]
    fn test_version_matches_requirement_canonical_equality() {
        // Regression test for #345: `Gem::Requirement#satisfied_by?` compares `=`/`!=`
        // operands via canonical `Gem::Version` equality, not raw string equality, so a
        // trailing-zero segment must not defeat the match.
        assert!(version_matches_requirement("1.6.0", "= 1.6"));
        assert!(!version_matches_requirement("1.6.0", "!= 1.6"));

        assert!(version_matches_requirement("1.6", "= 1.6.0"));
        assert!(!version_matches_requirement("1.6", "!= 1.6.0"));

        // Leading-zero digit run: RubyGems compares numeric segments by value, not by
        // string, so "06" and "6" are the same segment (#331-era `cmp_digits`).
        assert!(version_matches_requirement("1.6", "= 1.06"));
        assert!(!version_matches_requirement("1.6", "!= 1.06"));

        // Zero-padded prerelease tag run: "1.2.3-0.beta1" and "1.2.3-beta1" canonicalize
        // identically (#331 `strip_padding_before_tag`).
        assert!(version_matches_requirement(
            "1.2.3-beta1",
            "= 1.2.3-0.beta1"
        ));
        assert!(!version_matches_requirement(
            "1.2.3-beta1",
            "!= 1.2.3-0.beta1"
        ));
    }

    #[test]
    fn test_version_matches_requirement_bare_canonical_equality() {
        // Regression test for #345: a bare (no-operator) requirement compiles to `=` in
        // RubyGems (`Gem::Requirement.create("1.6.0")` -> `["=", ...]`), so it must use the
        // same canonical equality as the explicit `=` branch, not a raw string/prefix match.
        assert!(version_matches_requirement("1.6.0", "1.6"));
        assert!(version_matches_requirement("1.6", "1.6.0"));
        assert!(version_matches_requirement("1", "1.0"));

        // A bare requirement is an exact pin, not a family prefix: a version that merely
        // starts with the requirement's digits must not match unless canonically equal.
        assert!(!version_matches_requirement("1.6.13", "1.6"));
        assert!(!version_matches_requirement("1.60.0", "1.6"));
    }

    /// #1366: a `gem` call may declare more than one comma-separated constraint, joined by the
    /// parser into a single `", "`-separated requirement string — RubyGems' own
    /// `Gem::Requirement` is satisfied only when every constraint matches (AND, not OR).
    #[test]
    fn test_version_matches_requirement_multi_constraint() {
        assert!(version_matches_requirement("5.5.0", ">= 5.0, < 6.0"));
        assert!(!version_matches_requirement("6.0.0", ">= 5.0, < 6.0"));
        assert!(!version_matches_requirement("4.9.0", ">= 5.0, < 6.0"));

        assert!(version_matches_requirement(
            "5.5.0",
            ">= 5.0, < 6.0, != 5.6.0"
        ));
        assert!(!version_matches_requirement(
            "5.6.0",
            ">= 5.0, < 6.0, != 5.6.0"
        ));
    }

    #[test]
    fn test_version_matches_requirement_malformed_operand_fails_closed() {
        // Regression test for #345 M1: `compare_versions` silently skips bytes outside its
        // token alphabet, so without an explicit `is_valid_rubygems_version` gate a malformed
        // `=`/bare operand would wrongly match by ignoring the garbage suffix — where RubyGems
        // itself raises `BadRequirementError`. Both branches must fail closed (no match)
        // instead, matching their pre-#345 raw-string-equality behavior.
        assert!(!version_matches_requirement("1.0.0", "= 1.0.0!!!"));
        assert!(!version_matches_requirement("1.0.0", "1.0.0!!!"));
    }

    #[test]
    fn test_version_matches_requirement_doubled_not_equal_pins_divergent_extraction() {
        // Regression/pinning test for #1597 impl-critic finding M1: `Constraint::admits`'s and
        // `Constraint::explicitly_excludes`'s `!=` operand extraction are intentionally kept
        // different (`trim_start_matches` vs. a single `strip_prefix`) to preserve each
        // function's pre-refactor behavior exactly, including on a malformed doubled operator
        // like `!=!=x`. A future edit that "simplifies" these into one shared extraction would
        // silently change `version_explicitly_excluded_by_requirement`'s answer here from
        // `false` to `true` without this test failing to say so. `0.beta` (not a plain numeric
        // version) is required to reproduce the divergence: `canonicalize`'s start-anchored
        // `strip_padding_before_tag` is defeated by a leftover leading `!=` only when the
        // version string contains an alpha tag.
        assert!(!version_matches_requirement("0.beta", "!=!=0.beta"));
        assert!(!version_explicitly_excluded_by_requirement(
            "0.beta",
            "!=!=0.beta"
        ));
    }

    /// Oracle-equivalence test for #1472: the linear rewrites of `strip_trailing_padding` and
    /// `strip_padding_before_tag` must agree with their pre-#1472 quadratic reference bodies on
    /// every string over the alphabet that exercises every branch (`.`, `0`, a non-zero digit,
    /// and a letter), up to length 8 (4 + 4^2 + ... + 4^8 = 87,380 strings per function).
    #[test]
    fn test_canonicalize_helpers_match_reference_exhaustively() {
        const ALPHABET: [char; 4] = ['.', '0', '1', 'a'];
        const MAX_LEN: usize = 8;

        let mut strings: Vec<String> = ALPHABET.iter().map(|c| c.to_string()).collect();
        let mut checked = 0usize;
        for len in 1..=MAX_LEN {
            for s in &strings {
                assert_eq!(
                    strip_trailing_padding(s),
                    strip_trailing_padding_reference(s),
                    "strip_trailing_padding mismatch on {s:?}"
                );
                assert_eq!(
                    strip_padding_before_tag(s),
                    strip_padding_before_tag_reference(s),
                    "strip_padding_before_tag mismatch on {s:?}"
                );
                checked += 1;
            }
            if len < MAX_LEN {
                strings = strings
                    .iter()
                    .flat_map(|s| ALPHABET.iter().map(move |c| format!("{s}{c}")))
                    .collect();
            }
        }
        assert_eq!(checked, 87_380);
    }

    /// Perf regression test for #1472: both canonicalization helpers used to be O(n^2), taking
    /// seconds on a 200KB adversarial input in release builds. The linear rewrite must keep the
    /// run time proportional to the input length.
    #[test]
    fn test_compare_versions_linear_on_adversarial_input() {
        deps_core::test_util::scaling::assert_scaling(
            "compare_versions on adversarial input",
            deps_core::test_util::scaling::ExpectedGrowth::Linear,
            100_000,
            |repeats| {
                (
                    format!("1{}", ".0".repeat(repeats)),
                    format!("a.{}1", "0.".repeat(repeats)),
                )
            },
            |(trailing_shape, tag_shape)| {
                [
                    compare_versions("1.0.0", trailing_shape),
                    compare_versions(trailing_shape, "1.0.0"),
                    compare_versions("1.0.0", tag_shape),
                    compare_versions(tag_shape, "1.0.0"),
                ]
            },
        );
    }
}
