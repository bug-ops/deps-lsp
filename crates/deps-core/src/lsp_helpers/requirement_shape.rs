//! What the requirement text of an ecosystem may look like, for
//! [`crate::lsp_helpers::RequirementResolution::is_well_formed_requirement`] overrides.
//!
//! These reject text that cannot be a requirement; they do not prove that one parses.

const OPERATOR_CHARS: &[char] = &['<', '>', '=', '~', '^', '!'];
const OPERATORS: &[&str] = &[
    "", "<", ">", "<=", ">=", "=", "==", "===", "!=", "<>", "~", "~=", "~>", "^",
];
const INTERVAL_OPENERS: &[char] = &['[', '(', ']'];
const INTERVAL_CLOSERS: &[char] = &[']', ')', '['];

/// A `$var`, `${x}`, `$(Property)` or similar, which only the build can expand.
fn is_placeholder_word(text: &str) -> bool {
    !text.contains(char::is_whitespace)
        && ["$", "@(", "%(", "{{"]
            .iter()
            .any(|marker| text.contains(marker))
        && text.contains(char::is_alphanumeric)
}

/// Whether `text` is one word naming something: a version, tag, branch or placeholder.
///
/// Operators and brackets are not part of a word, except in a placeholder or a leading `~`.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::is_version_word;
///
/// assert!(is_version_word("master"));
/// assert!(!is_version_word("1.0]"));
/// assert!(!is_version_word("!!! nonsense"));
/// ```
#[must_use]
pub fn is_version_word(text: &str) -> bool {
    is_placeholder_word(text)
        || (!text.contains(|c: char| c.is_whitespace() || "<>=^!|,&;\"'[]()".contains(c))
            && text
                .chars()
                .any(|c| c.is_alphanumeric() || matches!(c, '*' | '+')))
}

/// Whether `text` is a version word or a set of Maven- or Ivy-style intervals.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::is_interval_set;
///
/// assert!(is_interval_set("[1.0, 2.0),(3.0,)"));
/// assert!(!is_interval_set("1.0]"));
/// ```
#[must_use]
pub fn is_interval_set(text: &str) -> bool {
    if is_version_word(text) {
        return true;
    }
    let text = text.trim();
    if !text.starts_with(INTERVAL_OPENERS) || !text.ends_with(INTERVAL_CLOSERS) {
        return false;
    }
    let mut bounds = text
        .split(',')
        .map(|bound| bound.trim_matches(|c: char| c.is_whitespace() || "[]()".contains(c)))
        .filter(|bound| !bound.is_empty())
        .peekable();
    bounds.peek().is_some() && bounds.all(is_version_word)
}

/// Whether `text` is a list of `operator version` comparators, as in `>= 1.0, < 2` or
/// `^1.0 || *@dev`, optionally wrapped in one pair of parentheses.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::is_comparator_list;
///
/// assert!(is_comparator_list("~> 1.2"));
/// assert!(is_comparator_list("*@beta"));
/// assert!(!is_comparator_list("^^^1"));
/// assert!(!is_comparator_list("!!! nonsense"));
/// ```
#[must_use]
pub fn is_comparator_list(text: &str) -> bool {
    let text = text.trim();
    let text = text
        .strip_prefix('(')
        .and_then(|inner| inner.strip_suffix(')'))
        .unwrap_or(text);
    let mut versions = 0_usize;
    let mut dangling_operator = false;
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, ',' | '|' | '&')) {
        if token.is_empty() || matches!(token, "-" | "as") {
            continue;
        }
        let version = token.trim_start_matches(OPERATOR_CHARS);
        let operator = token.strip_suffix(version).unwrap_or_default();
        if !OPERATORS.contains(&operator) {
            return false;
        }
        dangling_operator = version.is_empty();
        if dangling_operator {
            continue;
        }
        let lower = version.to_ascii_lowercase();
        let names_a_version = is_placeholder_word(version)
            || (!version.contains(['<', '>', '=', '[', ']', '(', ')'])
                && (version.contains(|c: char| c.is_ascii_digit() || c == '*')
                    || matches!(
                        lower.as_str(),
                        "x" | "any" | "latest" | "stable" | "release"
                    )
                    || ["@", "dev-", "latest."].iter().any(|prefix| {
                        lower
                            .strip_prefix(prefix)
                            .is_some_and(|rest| rest.contains(char::is_alphanumeric))
                    })));
        if !names_a_version {
            return false;
        }
        versions += 1;
    }
    versions > 0 && !dangling_operator
}

/// A requirement that names a release channel instead of versions, as npm's dist-tags do.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{RequirementTag, dist_tag};
///
/// assert_eq!(dist_tag("latest"), Some(RequirementTag::Latest));
/// assert_eq!(dist_tag("next"), Some(RequirementTag::Other));
/// assert_eq!(dist_tag("1.x"), None);
/// ```
#[must_use]
pub fn dist_tag(text: &str) -> Option<RequirementTag> {
    let mut chars = text.chars();
    let word = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    // `x` is a wildcard and `v1` a version.
    let version = matches!(text, "x" | "X")
        || text
            .strip_prefix(['v', 'x', 'X'])
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit() || c == '.'));
    (word && !version).then(|| {
        if text == "latest" {
            RequirementTag::Latest
        } else {
            RequirementTag::Other
        }
    })
}

/// What a dist-tag requirement points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequirementTag {
    /// The version the registry calls latest.
    Latest,
    /// A channel the version list does not describe.
    Other,
}

/// Whether `text` leaves the version to something else: a placeholder, or operators alone.
pub(super) fn names_no_version(text: &str) -> bool {
    ["$", "@(", "%(", "{{"]
        .iter()
        .any(|marker| text.contains(marker))
        || !text.contains(|c: char| c.is_alphanumeric() || matches!(c, '*' | '+'))
}
