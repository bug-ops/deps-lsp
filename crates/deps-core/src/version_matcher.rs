//! Requirement text normalisation shared by ecosystem grammars.

use std::borrow::Cow;

/// Collapses whitespace between a range/exclusion operator (`>=`, `<=`, `>`, `<`, `!=`) and its
/// version number, e.g. `">= 1.0 < 2.0"` becomes `">=1.0 <2.0"`.
///
/// Several ecosystem requirement grammars (Dart's pubspec constraints, Composer's version
/// constraints) accept a space after an operator, but the ecosystem's own AND-splitting logic
/// (splitting a requirement on whitespace to get individual clauses) would otherwise treat the
/// operator and its version as separate clauses — for `!=` specifically (fix-cycle, code-review
/// finding), an unnormalized `"!= 1.5.0"` splits into a bare `!=` token (its own version operand
/// stripped to empty, so it never excludes anything) and a bare `"1.5.0"` token that a
/// caller's exact-match fallback then misreads as an ordinary version PIN rather than part of
/// the exclusion — silently inverting the exclusion's effect.
///
/// Borrows `requirement` unchanged when there is no spaced operator to collapse (the common
/// case) instead of always allocating — callers that check many candidate versions against
/// the same requirement should normalize once and reuse the result rather than re-normalizing
/// per candidate.
///
/// # Examples
///
/// ```
/// # use deps_core::version_matcher::normalize_operator_spacing;
/// assert_eq!(normalize_operator_spacing(">= 1.0 < 2.0"), ">=1.0 <2.0");
/// assert_eq!(normalize_operator_spacing(">=1.0 <2.0"), ">=1.0 <2.0");
/// assert_eq!(normalize_operator_spacing(">=1.0 != 1.5.0 <2.0"), ">=1.0 !=1.5.0 <2.0");
/// assert_eq!(normalize_operator_spacing("= 1.0.0"), "=1.0.0");
/// ```
pub fn normalize_operator_spacing(requirement: &str) -> Cow<'_, str> {
    if !has_spaced_operator(requirement) {
        return Cow::Borrowed(requirement);
    }

    let mut result = String::with_capacity(requirement.len());
    let mut chars = requirement.chars().peekable();
    while let Some(c) = chars.next() {
        result.push(c);
        if c == '>' || c == '<' {
            if chars.peek() == Some(&'=') {
                result.push('=');
                chars.next();
            }
            while chars.peek().is_some_and(|ws| ws.is_whitespace()) {
                chars.next();
            }
        } else if c == '!' && chars.peek() == Some(&'=') {
            result.push('=');
            chars.next();
            while chars.peek().is_some_and(|ws| ws.is_whitespace()) {
                chars.next();
            }
        } else if c == '=' {
            // A bare `=` (Composer's exact-pin operator) has no second character of its own
            // to consume, unlike `!=`/`>=`/`<=` above, but still needs its trailing whitespace
            // collapsed — or a caller that AND-splits on whitespace (`deps-composer`'s
            // `walk_requirement`, #1603/impl-critic M5) misreads a spaced `"= 1.0.0"` as two
            // separate clauses: a bare `=` clause (matching nothing) AND-ed with a bare
            // `"1.0.0"` clause, silently making the requirement unsatisfiable.
            while chars.peek().is_some_and(|ws| ws.is_whitespace()) {
                chars.next();
            }
        }
    }
    Cow::Owned(result)
}

/// Reports whether `requirement` contains a `>`/`<`/`>=`/`<=`/`!=`/`=` operator immediately
/// followed by whitespace, i.e. whether [`normalize_operator_spacing`] would need to allocate.
/// Pure scan, no allocation, so the common no-op case stays cheap.
fn has_spaced_operator(requirement: &str) -> bool {
    let mut chars = requirement.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '>' || c == '<' {
            if chars.peek() == Some(&'=') {
                chars.next();
            }
            if chars.peek().is_some_and(|ws| ws.is_whitespace()) {
                return true;
            }
        } else if c == '!' && chars.peek() == Some(&'=') {
            chars.next();
            if chars.peek().is_some_and(|ws| ws.is_whitespace()) {
                return true;
            }
        } else if c == '=' && chars.peek().is_some_and(|ws| ws.is_whitespace()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::assert_matches;

    #[test]
    fn test_normalize_operator_spacing_collapses_spaced_operators() {
        assert_eq!(normalize_operator_spacing(">= 1.0 < 2.0"), ">=1.0 <2.0");
        assert_eq!(normalize_operator_spacing("> 1.0"), ">1.0");
        assert_eq!(normalize_operator_spacing("<= 1.0"), "<=1.0");
    }

    /// Code-review fix-cycle critical finding: an unnormalized spaced `!=` used to tokenize
    /// into a no-op bare `!=` and a bare version PIN, silently inverting an exclusion for every
    /// caller of this shared helper (Composer's `version_satisfies_requirement` and
    /// `composer_explicitly_excludes` both consume it).
    #[test]
    fn test_normalize_operator_spacing_collapses_spaced_not_equal() {
        assert_eq!(
            normalize_operator_spacing(">=1.0 != 1.5.0 <2.0"),
            ">=1.0 !=1.5.0 <2.0"
        );
        assert_eq!(normalize_operator_spacing("!= 1.5.0"), "!=1.5.0");
    }

    /// impl-critic M5: an unnormalized spaced bare `=` used to tokenize into a no-op bare `=`
    /// and a bare version PIN when a caller AND-splits on whitespace (`deps-composer`'s
    /// `walk_requirement`, since #1603's fix made that split unconditional for any multi-token
    /// result) — silently making the whole requirement unsatisfiable rather than an exact pin.
    #[test]
    fn test_normalize_operator_spacing_collapses_spaced_equals() {
        assert_eq!(normalize_operator_spacing("= 1.0.0"), "=1.0.0");
        assert_eq!(
            normalize_operator_spacing(">=1.0 = 1.5.0 <2.0"),
            ">=1.0 =1.5.0 <2.0"
        );
    }

    #[test]
    fn test_normalize_operator_spacing_borrows_when_no_spaced_operator() {
        let input = ">=1.0 <2.0";
        assert_matches!(
            normalize_operator_spacing(input),
            Cow::Borrowed(s) if s == input
        );
    }
}
