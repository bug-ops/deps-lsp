//! What the requirement text of an ecosystem may look like.
//!
//! Two strengths. The lax checks behind
//! [`crate::lsp_helpers::RequirementResolution::is_well_formed_requirement`] reject text that
//! cannot be a requirement. The strict ones behind
//! [`crate::lsp_helpers::RequirementResolution::recognises_bounded_requirement`] accept only
//! text that is positively recognised, and so may be rewritten. Neither proves that a
//! requirement parses.

const OPERATOR_CHARS: &[char] = &['<', '>', '=', '~', '^', '!'];
/// A comparator operator of any supported ecosystem, as written before an operand.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::ComparatorOperator;
///
/// let split = ComparatorOperator::split(">=1.0");
/// assert_eq!(split, Some((ComparatorOperator::GreaterOrEqual, "1.0")));
/// assert_eq!(ComparatorOperator::split("1.0"), Some((ComparatorOperator::Bare, "1.0")));
/// assert_eq!(ComparatorOperator::split("=>1.0"), None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparatorOperator {
    /// No operator written.
    Bare,
    /// `<`
    Less,
    /// `>`
    Greater,
    /// `<=`
    LessOrEqual,
    /// `>=`
    GreaterOrEqual,
    /// `=`
    Equal,
    /// `==`
    DoubleEqual,
    /// `===`
    TripleEqual,
    /// `!=`
    NotEqual,
    /// `<>`
    AngleNotEqual,
    /// `~`
    Tilde,
    /// `~=`
    TildeEqual,
    /// `~>`
    TildeGreater,
    /// `^`
    Caret,
}

impl ComparatorOperator {
    /// Splits `comparator` into the operator it starts with and the rest, `None` when its
    /// leading operator characters spell no operator.
    #[must_use]
    pub fn split(comparator: &str) -> Option<(Self, &str)> {
        let operand = comparator.trim_start_matches(OPERATOR_CHARS);
        let operator = match comparator.strip_suffix(operand)? {
            "" => Self::Bare,
            "<" => Self::Less,
            ">" => Self::Greater,
            "<=" => Self::LessOrEqual,
            ">=" => Self::GreaterOrEqual,
            "=" => Self::Equal,
            "==" => Self::DoubleEqual,
            "===" => Self::TripleEqual,
            "!=" => Self::NotEqual,
            "<>" => Self::AngleNotEqual,
            "~" => Self::Tilde,
            "~=" => Self::TildeEqual,
            "~>" => Self::TildeGreater,
            "^" => Self::Caret,
            _ => return None,
        };
        Some((operator, operand))
    }
}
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
        let Some((_, version)) = ComparatorOperator::split(token) else {
            return false;
        };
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

/// The characters one version is written with, wildcard included.
fn is_version_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'*'))
}

/// Whether `text` is one version starting with a digit or a `*` wildcard.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::is_numeric_led_version;
///
/// assert!(is_numeric_led_version("1.0.0-beta.1"));
/// assert!(is_numeric_led_version("*"));
/// assert!(!is_numeric_led_version("v1.0"));
/// assert!(!is_numeric_led_version("foo:1.0"));
/// ```
#[must_use]
pub fn is_numeric_led_version(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_digit() || c == '*') && is_version_token(text)
}

/// Whether `text` is the operand of a comparator: a version starting with a digit or a wildcard
/// (`*`, `x`, `X`), after an optional `v`.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::is_version_operand;
///
/// assert!(is_version_operand("v1.2.3"));
/// assert!(is_version_operand("x"));
/// assert!(!is_version_operand("latest"));
/// assert!(!is_version_operand("xyz"));
/// ```
#[must_use]
pub fn is_version_operand(text: &str) -> bool {
    let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
    let wildcard_led = matches!(text.split(['.', '-', '+']).next(), Some("x" | "X"));
    is_numeric_led_version(text) || (wildcard_led && is_version_token(text))
}

/// Whether `text` is a list of `operator operand` comparators, each pair accepted by `accepts`.
///
/// Comparators are joined by whitespace, `,`, `|` or a `-` hyphen range. An operator may be
/// separated from its operand by whitespace; `accepts` then gets both together. The operators
/// are those of every ecosystem ([`ComparatorOperator`]), so `accepts` names the ones its own
/// grammar has.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{
///     ComparatorOperator, is_strict_comparator_list, is_version_operand,
/// };
///
/// let recognised = |text| is_strict_comparator_list(text, |_, operand| is_version_operand(operand));
/// assert!(recognised(">= 1.0, < 2"));
/// assert!(recognised("^1.0 || ^2.0"));
/// assert!(recognised("1.0.0 - 2.0.0"));
/// assert!(!recognised("=>1.0"));
/// assert!(!recognised("(1.0)"));
/// assert!(!recognised("foo:^1.0.0"));
///
/// let caret_only = |text| {
///     is_strict_comparator_list(text, |operator, _| operator == ComparatorOperator::Caret)
/// };
/// assert!(caret_only("^ 1.0"));
/// assert!(!caret_only("~1.0"));
/// ```
#[must_use]
pub fn is_strict_comparator_list(
    text: &str,
    accepts: impl Fn(ComparatorOperator, &str) -> bool,
) -> bool {
    let mut operands = 0_usize;
    let mut detached = None;
    let mut dangling_range = false;
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, ',' | '|')) {
        if token.is_empty() {
            continue;
        }
        if token == "-" {
            if operands == 0 || detached.is_some() || dangling_range {
                return false;
            }
            dangling_range = true;
            continue;
        }
        let Some((written, operand)) = ComparatorOperator::split(token) else {
            return false;
        };
        let operator = match detached.take() {
            Some(_) if written != ComparatorOperator::Bare => return false,
            Some(operator) => operator,
            None => written,
        };
        if operand.is_empty() {
            detached = Some(operator);
            continue;
        }
        if !accepts(operator, operand) {
            return false;
        }
        operands += 1;
        dangling_range = false;
    }
    operands > 0 && detached.is_none() && !dangling_range
}

/// Whether `text` is one named Maven- or Gradle-style version (`1.0`, `Hoxton.SR12`, `r09`,
/// `1.+`), not a channel keyword such as `LATEST` or `latest.release`.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::is_named_version;
///
/// assert!(is_named_version("Hoxton.SR12"));
/// assert!(is_named_version("1.+"));
/// assert!(!is_named_version("RELEASE"));
/// assert!(!is_named_version("1.0:x"));
/// ```
#[must_use]
pub fn is_named_version(text: &str) -> bool {
    let channel = text.eq_ignore_ascii_case("latest")
        || text.eq_ignore_ascii_case("release")
        || text
            .get(..7)
            .is_some_and(|head| head.eq_ignore_ascii_case("latest."));
    !channel
        && !text.contains('*')
        && is_version_token(text)
        && text.contains(|c: char| c.is_ascii_alphanumeric() || c == '+')
}

/// What the bounds of an interval may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionOperand {
    /// [`is_numeric_led_version`], as NuGet's ranges.
    NumericLed,
    /// [`is_named_version`], as Maven's and Gradle's.
    Named,
}

impl VersionOperand {
    fn accepts(self, text: &str) -> bool {
        match self {
            Self::NumericLed => is_numeric_led_version(text),
            Self::Named => is_named_version(text),
        }
    }
}

/// Which brackets open and close an interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntervalBrackets {
    /// `[` or `(` to `]` or `)`.
    Standard,
    /// Also Gradle's reversed `]` as an opener and `[` as a closer.
    Reversible,
}

/// The number of intervals in `text` (above one for a union such as `[1,2),[3,4)`), `None`
/// when it is not a list of well-formed intervals.
///
/// `[1.0]` is the only form with a single bound; any other has two, at least one of them
/// written.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{IntervalBrackets, VersionOperand, count_intervals};
///
/// let count = |text| count_intervals(text, VersionOperand::Named, IntervalBrackets::Standard);
/// assert_eq!(count("[1.0,2.0),(3.0,)"), Some(2));
/// assert_eq!(count("(1.0)"), None);
/// assert_eq!(count("]1.0,2.0]"), None);
/// ```
#[must_use]
pub fn count_intervals(
    text: &str,
    operand: VersionOperand,
    brackets: IntervalBrackets,
) -> Option<usize> {
    let (openers, closers): (&[char], &[char]) = match brackets {
        IntervalBrackets::Standard => (&['[', '('], &[']', ')']),
        IntervalBrackets::Reversible => (INTERVAL_OPENERS, INTERVAL_CLOSERS),
    };
    let mut rest = text.trim();
    let mut count = 0_usize;
    loop {
        let opener = rest.chars().next().filter(|c| openers.contains(c))?;
        let body = rest.strip_prefix(opener)?;
        let (bounds, tail) = body.split_at(body.find(['[', ']', '(', ')'])?);
        let closer = tail.chars().next().filter(|c| closers.contains(c))?;
        let mut parts = bounds.split(',').map(str::trim);
        let well_formed = match (parts.next(), parts.next(), parts.next()) {
            (Some(exact), None, _) => opener == '[' && closer == ']' && operand.accepts(exact),
            (Some(lower), Some(upper), None) => {
                !(lower.is_empty() && upper.is_empty())
                    && [lower, upper]
                        .iter()
                        .all(|bound| bound.is_empty() || operand.accepts(bound))
            }
            _ => false,
        };
        if !well_formed {
            return None;
        }
        count += 1;
        rest = tail.strip_prefix(closer)?.trim_start();
        if rest.is_empty() {
            return Some(count);
        }
        rest = rest.strip_prefix(',')?.trim_start();
    }
}

/// Whether `text` names a git commit, tag or branch: a version word holding no `:` or `@`.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::is_git_ref_name;
///
/// assert!(is_git_ref_name("release/v4"));
/// assert!(!is_git_ref_name("git@github.com:u/r.git"));
/// ```
#[must_use]
pub fn is_git_ref_name(text: &str) -> bool {
    is_version_word(text) && !text.contains([':', '@'])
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
