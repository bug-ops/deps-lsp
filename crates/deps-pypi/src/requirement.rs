//! Reading of a declared requirement string as a PEP 440 specifier set, accepting the Poetry
//! shapes (`2.1.0`, `1.2.*`, `*`, `^1.2`, `~1.2`) that PEP 440 does not know.
//!
//! The translation follows `poetry-core`'s `constraints.version.parser`. No dialect flag is
//! needed for PEP 621 and `requirements.txt`: those shapes fail PEP 508 parsing there, so they
//! never become a dependency's requirement. `Pipfile` strings are not PEP 508 checked and share
//! this reading: `*` means any version there too, and a bare version, which pipenv rejects, is
//! read as exact.

use pep440_rs::{Operator, Version, VersionSpecifier, VersionSpecifiers};
use std::str::FromStr;

/// One comma-separated clause of a requirement.
enum Term {
    /// `*`
    Any,
    /// A bare `1.2.3`, an exact requirement.
    Exact(Version),
    /// A bare `1.2.*`
    Prefix(Version),
    /// `^1.2.3`: up to the next change of the leftmost non-zero segment.
    Caret(Version),
    /// `~1.2.3`: up to the next minor, or the next major for `~1`.
    Tilde(Version),
    /// A PEP 440 specifier such as `>=1.0` or `~=1.2`.
    Specifier(VersionSpecifier),
}

impl Term {
    fn parse(term: &str) -> Option<Self> {
        let term = term.trim();
        if term == "*" {
            return Some(Self::Any);
        }
        if let Some(rest) = term.strip_prefix('^') {
            return Version::from_str(rest.trim()).ok().map(Self::Caret);
        }
        if let Some(rest) = term.strip_prefix('~')
            && !rest.starts_with('=')
        {
            return Version::from_str(rest.trim()).ok().map(Self::Tilde);
        }
        if let Some(prefix) = term.strip_suffix(".*")
            && let Ok(version) = Version::from_str(prefix)
        {
            return Some(Self::Prefix(version));
        }
        if let Ok(version) = Version::from_str(term) {
            return Some(Self::Exact(version));
        }
        VersionSpecifier::from_str(term).ok().map(Self::Specifier)
    }

    /// The specifiers this term stands for, `None` if PEP 440 cannot express it.
    fn into_specifiers(self) -> Option<Vec<VersionSpecifier>> {
        Some(match self {
            Self::Any => Vec::new(),
            Self::Exact(version) => vec![VersionSpecifier::equals_version(version)],
            Self::Prefix(version) => {
                vec![VersionSpecifier::from_version(Operator::EqualStar, version).ok()?]
            }
            Self::Caret(version) => {
                let upper = caret_upper_bound(&version)?;
                bounded(version, upper)?
            }
            Self::Tilde(version) => {
                let upper = tilde_upper_bound(&version)?;
                bounded(version, upper)?
            }
            Self::Specifier(specifier) => vec![specifier],
        })
    }
}

fn bounded(lower: Version, upper: Version) -> Option<Vec<VersionSpecifier>> {
    Some(vec![
        VersionSpecifier::from_version(Operator::GreaterThanEqual, lower).ok()?,
        VersionSpecifier::from_version(Operator::LessThan, upper).ok()?,
    ])
}

/// `poetry-core`'s `Version.next_breaking`.
fn caret_upper_bound(version: &Version) -> Option<Version> {
    let release = match *version.release() {
        [major] => vec![major.checked_add(1)?],
        [0, 0, patch, ..] => vec![0, 0, patch.checked_add(1)?],
        [0, minor, ..] => vec![0, minor.checked_add(1)?],
        [major, ..] => vec![major.checked_add(1)?],
        [] => return None,
    };
    Some(Version::new(release).with_epoch(version.epoch()))
}

fn tilde_upper_bound(version: &Version) -> Option<Version> {
    let release = match *version.release() {
        [major] => vec![major.checked_add(1)?],
        [major, minor, ..] => vec![major, minor.checked_add(1)?],
        [] => return None,
    };
    Some(Version::new(release).with_epoch(version.epoch()))
}

/// A Poetry spelling that a rewrite keeps.
pub(crate) enum RewriteShape {
    /// A bare version.
    Exact,
    /// A single `^` clause, with the version it names.
    Caret(Version),
    /// A single `~` clause, with the version it names.
    Tilde(Version),
}

/// `None` for every other requirement, which is rewritten by the PEP 440 rules.
pub(crate) fn rewrite_shape(requirement: &str) -> Option<RewriteShape> {
    match Term::parse(requirement)? {
        Term::Exact(_) => Some(RewriteShape::Exact),
        Term::Caret(version) => Some(RewriteShape::Caret(version)),
        Term::Tilde(version) => Some(RewriteShape::Tilde(version)),
        Term::Any | Term::Prefix(_) | Term::Specifier(_) => None,
    }
}

/// Reads `requirement` as a PEP 440 specifier set, falling back to the Poetry shapes.
///
/// A comma joins clauses that must all hold. `None` for anything else, including Poetry's `||`
/// unions and space-separated clauses.
pub(crate) fn parse_requirement(requirement: &str) -> Option<VersionSpecifiers> {
    if let Ok(specifiers) = VersionSpecifiers::from_str(requirement) {
        return Some(specifiers);
    }
    let mut specifiers = Vec::new();
    // `poetry-core` tolerates a trailing comma.
    for term in requirement.trim().trim_end_matches(',').split(',') {
        specifiers.extend(Term::parse(term)?.into_specifiers()?);
    }
    Some(specifiers.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn specifiers(requirement: &str) -> Option<String> {
        parse_requirement(requirement).map(|s| s.to_string())
    }

    #[test]
    fn poetry_shapes_translate_to_pep440() {
        for (requirement, expected) in [
            ("2.34.2", "==2.34.2"),
            ("1.2.*", "==1.2.*"),
            ("2.0.0rc1", "==2.0.0rc1"),
            ("*", ""),
            ("^1.2.3", ">=1.2.3, <2"),
            ("^ 1.2", ">=1.2, <2"),
            ("^1", ">=1, <2"),
            ("^0.2.3", ">=0.2.3, <0.3"),
            ("^0.2", ">=0.2, <0.3"),
            ("^0.0.3", ">=0.0.3, <0.0.4"),
            ("^0.0", ">=0.0, <0.1"),
            ("^0", ">=0, <1"),
            ("^1!1.2", ">=1!1.2, <1!2"),
            ("^2.0.0rc1", ">=2.0.0rc1, <3"),
            ("~1.2.3", ">=1.2.3, <1.3"),
            ("~1.2", ">=1.2, <1.3"),
            ("~1", ">=1, <2"),
            ("^1.2,!=1.5.0", ">=1.2, !=1.5.0, <2"),
            ("^1.2,", ">=1.2, <2"),
        ] {
            let expected = VersionSpecifiers::from_str(expected).unwrap().to_string();
            assert_eq!(specifiers(requirement), Some(expected), "{requirement}");
        }
    }

    #[test]
    fn pep440_requirements_keep_their_meaning() {
        for requirement in [">=1.0,<2.0", "~=1.2", "==1.2.*", "!=1.5.0", "===1.2.3", ""] {
            assert_eq!(
                parse_requirement(requirement),
                VersionSpecifiers::from_str(requirement).ok(),
                "{requirement}"
            );
        }
    }

    #[test]
    fn unmodelled_requirements_are_rejected() {
        for requirement in [
            "^1.2 || ^2.0",
            "^1.2 <1.5",
            "=>1",
            "^",
            "~",
            "^1.*",
            "^1.0+local",
            "^18446744073709551615",
            "latest",
            "{{ version }}",
        ] {
            assert_eq!(parse_requirement(requirement), None, "{requirement}");
        }
    }

    #[test]
    fn caret_excludes_pre_releases_of_its_upper_bound() {
        let caret = parse_requirement("^1.2").unwrap();
        let contains = |v: &str| caret.contains(&Version::from_str(v).unwrap());
        assert!(contains("1.9.9"));
        assert!(!contains("2.0.0rc1"));
        assert!(!contains("2.0.0.dev1"));
        assert!(!contains("2.0.0"));
        assert!(!contains("1.1.9"));
    }
}
