//! Reading of a declared requirement string as PEP 440 specifier sets, accepting the Poetry
//! shapes (`2.1.0`, `=2.1.0`, `1.2.*`, `*`, `^1.2`, `~1.2`, space-separated clauses and `||`
//! unions) that PEP 440 does not know.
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
    /// `=1.2.3`, Poetry's single-equals spelling of an exact requirement.
    EqualsSign(Version),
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
        if let Some(rest) = term.strip_prefix('=')
            && let Ok(version) = Version::from_str(rest.trim())
        {
            return Some(Self::EqualsSign(version));
        }
        VersionSpecifier::from_str(term).ok().map(Self::Specifier)
    }

    /// The specifiers this term stands for, `None` if PEP 440 cannot express it.
    fn into_specifiers(self) -> Option<Vec<VersionSpecifier>> {
        Some(match self {
            Self::Any => Vec::new(),
            Self::Exact(version) | Self::EqualsSign(version) => {
                vec![VersionSpecifier::equals_version(version)]
            }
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
    /// `=` followed by a version.
    EqualsSign,
    /// A single `^` clause, with the version it names.
    Caret(Version),
    /// A single `~` clause, with the version it names.
    Tilde(Version),
}

/// `None` for every other requirement, which is rewritten by the PEP 440 rules.
pub(crate) fn rewrite_shape(requirement: &str) -> Option<RewriteShape> {
    match Term::parse(requirement)? {
        Term::Exact(_) => Some(RewriteShape::Exact),
        Term::EqualsSign(_) => Some(RewriteShape::EqualsSign),
        Term::Caret(version) => Some(RewriteShape::Caret(version)),
        Term::Tilde(version) => Some(RewriteShape::Tilde(version)),
        Term::Any | Term::Prefix(_) | Term::Specifier(_) => None,
    }
}

/// A Poetry requirement: a non-empty union of PEP 440 specifier sets, satisfied by a version
/// that satisfies any one of them. Without `||` it has a single branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PoetryRequirement {
    first: VersionSpecifiers,
    rest: Vec<VersionSpecifiers>,
}

impl From<VersionSpecifiers> for PoetryRequirement {
    fn from(branch: VersionSpecifiers) -> Self {
        Self {
            first: branch,
            rest: Vec::new(),
        }
    }
}

impl PoetryRequirement {
    fn branches(&self) -> impl Iterator<Item = &VersionSpecifiers> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    /// Whether the requirement has several `||` branches, which no single version can replace
    /// without dropping the others.
    pub(crate) const fn is_union(&self) -> bool {
        !self.rest.is_empty()
    }

    /// Every specifier of every branch.
    pub(crate) fn specifiers(&self) -> impl Iterator<Item = &VersionSpecifier> {
        self.branches().flat_map(|branch| branch.iter())
    }

    /// Whether some branch admits `version`.
    pub(crate) fn contains(&self, version: &Version) -> bool {
        self.branches()
            .any(|branch| branch.iter().all(|spec| specifier_contains(spec, version)))
    }

    /// Whether some branch bans `version` with a `!=`/`!=X.*` specifier. Any branch counts, not
    /// all: the caller rejects a fallback on `true`, so an ambiguous union fails closed.
    pub(crate) fn explicitly_excludes(&self, version: &Version) -> bool {
        self.specifiers().any(|spec| {
            matches!(spec.operator(), Operator::NotEqual | Operator::NotEqualStar)
                && !specifier_contains(spec, version)
        })
    }
}

/// [`VersionSpecifier::contains`] corrected where `pep440_rs` 0.7 departs from PEP 440: `==V.*`
/// and `!=V.*` pad the release with zeros (#2699), and `<V` and `>V` reject only the
/// pre-releases and post-releases of `V` itself, not all those sharing its release numbers
/// (#2696).
fn specifier_contains(spec: &VersionSpecifier, version: &Version) -> bool {
    let in_series = || {
        let prefix = spec.version();
        let release = version.release();
        let padded = release.iter().copied().chain(std::iter::repeat(0));
        prefix.epoch() == version.epoch()
            && prefix
                .release()
                .iter()
                .copied()
                .zip(padded)
                .all(|(p, v)| p == v)
    };
    match spec.operator() {
        Operator::EqualStar => in_series(),
        Operator::NotEqualStar => !in_series(),
        Operator::LessThan => {
            let bound = spec.version();
            // Unless `V` is a pre-release, `<V` stops at `V.dev0`, the first pre-release of `V`.
            let limit = if bound.any_prerelease() {
                bound.clone()
            } else {
                bound.clone().with_dev(Some(0))
            };
            version.clone().without_local() < limit
        }
        Operator::GreaterThan => {
            let public = version.clone().without_local();
            let post_of_bound = public.is_post()
                && public.clone().with_post(None).with_dev(None) == *spec.version();
            public > *spec.version() && !post_of_bound
        }
        _ => spec.contains(version),
    }
}

/// Splits one union branch into clauses on commas and whitespace. A token made only of operator
/// characters (`^`, `>=`) is joined to the token after it, so `^ 1.2` and `>= 1.2` stay whole.
/// `None` for an empty branch or a dangling operator.
fn clauses(branch: &str) -> Option<Vec<String>> {
    let mut clauses = Vec::new();
    let mut pending = String::new();
    for token in branch
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|token| !token.is_empty())
    {
        pending.push_str(token);
        if !token.chars().all(|c| "^~=<>!".contains(c)) {
            clauses.push(std::mem::take(&mut pending));
        }
    }
    (pending.is_empty() && !clauses.is_empty()).then_some(clauses)
}

fn parse_branch(branch: &str) -> Option<VersionSpecifiers> {
    let mut specifiers = Vec::new();
    for clause in clauses(branch)? {
        specifiers.extend(Term::parse(&clause)?.into_specifiers()?);
    }
    Some(specifiers.into_iter().collect())
}

/// Reads `requirement` as PEP 440 specifier sets, falling back to the Poetry shapes.
///
/// Clauses of one branch are joined by a comma or whitespace and must all hold; `||` or `|`
/// separates branches, any of which may hold. `None` for anything else.
pub(crate) fn parse_requirement(requirement: &str) -> Option<PoetryRequirement> {
    if let Ok(specifiers) = VersionSpecifiers::from_str(requirement) {
        return Some(specifiers.into());
    }
    let mut branches = requirement
        .trim()
        .replace("||", "|")
        .split('|')
        .map(parse_branch)
        .collect::<Option<Vec<_>>>()?
        .into_iter();
    let first = branches.next()?;
    Some(PoetryRequirement {
        first,
        rest: branches.collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn specifiers(requirement: &str) -> Option<String> {
        parse_requirement(requirement).map(|r| {
            r.branches()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" || ")
        })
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
                VersionSpecifiers::from_str(requirement)
                    .ok()
                    .map(PoetryRequirement::from),
                "{requirement}"
            );
        }
    }

    #[test]
    fn unions_and_space_separated_clauses_translate_to_pep440() {
        for (requirement, expected) in [
            ("^1.0 || ^3.0", ">=1.0, <2 || >=3.0, <4"),
            ("^1.0 | ^3.0", ">=1.0, <2 || >=3.0, <4"),
            (">=2.0 <3.0", ">=2.0, <3.0"),
            (">= 2.0, < 3.0", ">=2.0, <3.0"),
            ("^ 1.2 !=1.5", ">=1.2, !=1.5, <2"),
            ("=2.34.2", "==2.34.2"),
            ("* || ^1", " || >=1, <2"),
        ] {
            assert_eq!(
                specifiers(requirement).as_deref(),
                Some(expected),
                "{requirement}"
            );
        }
    }

    /// #2696: `<V` and `>V` reject only the pre-releases and post-releases of `V` itself.
    #[test]
    fn exclusive_comparisons_follow_pep440() {
        for (requirement, candidate, expected) in [
            ("<1.0rc1", "1.0b1", true),
            ("<1.0rc1", "1.0rc1", false),
            ("<1!1.0", "1.0a1", true),
            ("<1!1.0", "1!1.0a1", false),
            ("<1.0", "1.0rc1", false),
            ("<1.0", "1.0.dev0+local", false),
            ("<1.0.0", "1.0rc1", false),
            ("<1.0", "0.9rc1", true),
            ("<1.0.post1", "1.0rc1", true),
            ("<1.0.post1", "1.0.post1.dev0", false),
            ("<1.0.post1", "1.0", true),
            (">1.0a1", "1.0.post1", true),
            (">1.0a1", "1.0a1.post1", false),
            (">1.0.dev1", "1.0.post1", true),
            (">1.0", "1.0.post1", false),
            (">1.0", "1.0.0.post1.dev0", false),
            (">1.0", "1.0+local", false),
            (">1.0", "1.0.1", true),
            (">1.7.post2", "1.7.0.post3", true),
            (">1.7.post2", "1.7.0", false),
            (">1.0", "1!1.0.post1", true),
            (">1!1.0", "1.0.post1", false),
        ] {
            let parsed = parse_requirement(requirement).unwrap();
            assert_eq!(
                parsed.contains(&Version::from_str(candidate).unwrap()),
                expected,
                "{requirement} with {candidate}"
            );
        }
    }

    #[test]
    fn union_matches_any_branch_and_excludes_on_any_ban() {
        let requirement = parse_requirement("^1.0,!=1.5 || ^3.0").unwrap();
        let version = |v: &str| Version::from_str(v).unwrap();

        assert!(requirement.contains(&version("1.2")));
        assert!(requirement.contains(&version("3.1")));
        assert!(!requirement.contains(&version("1.5")));
        assert!(!requirement.contains(&version("2.0")));
        assert!(requirement.explicitly_excludes(&version("1.5")));
        assert!(!requirement.explicitly_excludes(&version("2.0")));
    }

    /// Regression for #2699: a candidate shorter than the wildcard prefix is zero-padded.
    #[test]
    fn wildcard_zero_pads_a_shorter_candidate() {
        for (version, prefix, in_series) in [
            ("1", "1.2", false),
            ("1", "1.0", true),
            ("1", "1.0.0", true),
            ("1.2", "1.2.0", true),
            ("1.2", "1.2.1", false),
            ("1.2rc1", "1.2.0", true),
            ("1.2.post1", "1.2.1", false),
            ("1.2+local", "1.2.0", true),
            ("1.2.5", "1.2", true),
            ("1.3", "1.2", false),
            ("1!1", "1.0", false),
            ("1!1", "1!1.0", true),
        ] {
            let candidate = Version::from_str(version).unwrap();
            for (requirement, expected) in [
                (format!("=={prefix}.*"), in_series),
                (format!("!={prefix}.*"), !in_series),
            ] {
                let parsed = parse_requirement(&requirement).unwrap();
                assert_eq!(
                    parsed.contains(&candidate),
                    expected,
                    "{version} {requirement}"
                );
                assert_eq!(
                    parsed.explicitly_excludes(&candidate),
                    requirement.starts_with("!=") && !expected,
                    "{version} {requirement}"
                );
            }
        }
    }

    #[test]
    fn unmodelled_requirements_are_rejected() {
        for requirement in [
            "^1.2 ||",
            "|| ^1.2",
            "^1.2 || ^",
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
