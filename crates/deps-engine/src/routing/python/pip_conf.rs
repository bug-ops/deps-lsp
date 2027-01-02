//! The `pip.conf` format, read as the `configparser` pip uses reads it, so that a file pip
//! rejects is never taken for one that sets nothing.

use std::collections::HashSet;
use std::fmt;

use deps_core::operator_routing::pip_files::is_python_space;

/// A `pip.conf` key that says where packages come from, or how to log in there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PipKey {
    Constraint,
    Requirement,
    IndexUrl,
    PypiUrl,
    ExtraIndexUrl,
    FindLinks,
    NoIndex,
    /// Names no source: says whether the keyring holds the login of one.
    KeyringProvider,
}

impl PipKey {
    /// The key `name` spells, in any case, with `_` for `-` and with leading dashes.
    fn of(name: &str) -> Option<Self> {
        let name = name.trim_start_matches('-').replace('_', "-");
        [
            ("constraint", Self::Constraint),
            ("requirement", Self::Requirement),
            ("index-url", Self::IndexUrl),
            ("pypi-url", Self::PypiUrl),
            ("extra-index-url", Self::ExtraIndexUrl),
            ("find-links", Self::FindLinks),
            ("no-index", Self::NoIndex),
            ("keyring-provider", Self::KeyringProvider),
        ]
        .into_iter()
        .find_map(|(known, key)| known.eq_ignore_ascii_case(&name).then_some(key))
    }
}

/// A value a `pip.conf` gives one [`PipKey`]; a value spread over lines gives several.
#[derive(PartialEq, Eq)]
pub(super) struct PipSetting<'a> {
    pub(super) key: PipKey,
    /// Whether the section is written exactly `[global]`.
    pub(super) in_global: bool,
    pub(super) value: &'a str,
}

/// Leaves out the value, which may hold index credentials.
impl fmt::Debug for PipSetting<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipSetting")
            .field("key", &self.key)
            .field("in_global", &self.in_global)
            .finish_non_exhaustive()
    }
}

/// The settings of `content`, or `None` where pip rejects the file and so reads none of it:
/// text before the first section, a line that assigns nothing, or a repeated section or key.
pub(super) fn pip_settings(content: &str) -> Option<Vec<PipSetting<'_>>> {
    let mut settings = Vec::new();
    let mut sections = HashSet::new();
    let mut options = HashSet::new();
    let mut section = None;
    let mut in_global = false;
    let mut option_indent = None;
    let mut key = None;
    // pip reads with universal newlines, so a lone `\r` ends a line too.
    for line in content.split(['\r', '\n']) {
        let text = line.trim_matches(is_python_space);
        if text.is_empty() || text.starts_with(['#', ';']) {
            continue;
        }
        let indent = line.chars().take_while(|&c| is_python_space(c)).count();
        let continues = option_indent.is_some_and(|option| indent > option);
        if !continues && let Some(header) = section_header(text) {
            if header != "DEFAULT" && !sections.insert(header) {
                return None;
            }
            section = Some(header);
            in_global = line.trim_end() == "[global]";
            option_indent = None;
            key = None;
            continue;
        }
        let assignment = text.split_once(['=', ':']).map(|(name, value)| {
            (
                name.trim_end_matches(is_python_space),
                value.trim_start_matches(is_python_space),
            )
        });
        let value = if continues {
            // More of the value above, unless it assigns a key read here: then what it was
            // meant to set counts.
            match assignment.and_then(|(name, value)| Some((PipKey::of(name)?, value))) {
                Some((named, value)) => {
                    key = Some(named);
                    value
                }
                None => text,
            }
        } else {
            let section = section?;
            let (name, value) = assignment?;
            if name.is_empty() || !options.insert((section, option_name(name))) {
                return None;
            }
            option_indent = Some(indent);
            key = PipKey::of(name);
            value
        };
        if let Some(key) = key {
            settings.push(PipSetting {
                key,
                in_global,
                value,
            });
        }
    }
    Some(settings)
}

/// The name of a section header, as `configparser`'s `\[(?P<header>.+)\]` matches it.
fn section_header(text: &str) -> Option<&str> {
    let (name, _) = text.strip_prefix('[')?.rsplit_once(']')?;
    (!name.is_empty()).then_some(name)
}

/// The name pip stores an option under, which decides whether two lines repeat one: pip's
/// `optionxform` also folds `_` and a leading `--`.
fn option_name(name: &str) -> String {
    let name = name.to_lowercase().replace('_', "-");
    name.strip_prefix("--")
        .map_or_else(|| name.clone(), str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_pip_rejects_gives_nothing() {
        for content in [
            "[global]\nindex-url\n    https://r.example/simple",
            "[global]\ntimeout = 5\nstray",
            "[global]\n= 5",
            "[global]\n[]",
            "[global]\ntimeout = 5\n[global]\nretries = 1",
            "[global]\ntimeout = 5\ntimeout = 6",
            "[global]\nindex-url = a\n--Index_Url = b",
            "[DEFAULT]\ntimeout = 5\n[DEFAULT]\ntimeout = 6",
            "[global]\r[global]\r",
            "[global]\n  timeout = 5\n  stray",
        ] {
            assert_eq!(pip_settings(content), None, "{content:?}");
        }
    }

    #[test]
    fn debug_leaves_out_the_value() {
        let content = "[global]\nindex-url = https://user:hunter2@r.example/simple";

        let rendered = format!("{:?}", pip_settings(content).unwrap());

        assert!(!rendered.contains("hunter2"), "{rendered}");
    }

    #[test]
    fn a_file_pip_reads_is_read() {
        for content in [
            "",
            "[global] junk\ntimeout = 5",
            "  [global]\ntimeout: 5",
            "[global]\ntimeout = 5\n  and more\n\n  # comment\n  and more",
            "[global]\ntimeout = 5\n[install]\ntimeout = 5",
            "[DEFAULT]\ntimeout = 5\n[DEFAULT]\nretries = 1",
            "[global]\n\u{1f}timeout = 5",
        ] {
            assert!(pip_settings(content).is_some(), "{content:?}");
        }
    }

    #[test]
    fn lines_end_at_a_lone_carriage_return() {
        for content in [
            "[global]\rindex-url = https://r.example/simple\r",
            "\u{1f}[global]\n\u{1f}index-url = https://r.example/simple\u{1f}",
        ] {
            let settings = pip_settings(content).unwrap();
            let values: Vec<_> = settings.iter().map(|s| (s.key, s.value)).collect();
            assert_eq!(
                values,
                [(PipKey::IndexUrl, "https://r.example/simple")],
                "{content:?}"
            );
        }
    }
}
