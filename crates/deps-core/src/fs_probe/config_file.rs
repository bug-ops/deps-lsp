//! The read of a configuration file whose absence and unreadability mean different things.

use std::fmt;
use std::path::Path;

use crate::config_trust::may_exist;

/// Largest configuration or manifest file that is read.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// What a configuration path holds.
///
/// # Examples
///
/// ```
/// use std::assert_matches;
///
/// use deps_core::fs_probe::{ConfigFile, read_config};
///
/// let missing = read_config("/nonexistent/pip.conf".as_ref());
/// assert_matches!(missing, ConfigFile::Missing);
/// ```
pub enum ConfigFile {
    /// Nothing is there, so it declares nothing.
    Missing,
    /// Something is there that was not read, so it may declare anything.
    Unreadable,
    /// The file's text.
    Text(String),
}

/// Leaves out the text, which may hold credentials.
impl fmt::Debug for ConfigFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "Missing",
            Self::Unreadable => "Unreadable",
            Self::Text(_) => "Text(..)",
        })
    }
}

/// Reads the file at `path`, at most 4 MiB, through symlinks to a regular file only: anything
/// else could block the read or be this process's own input, so it is unreadable and never
/// opened.
///
/// [`ConfigFile::Missing`] is answered only when the path certainly does not exist.
///
/// # Examples
///
/// ```
/// use std::assert_matches;
///
/// use deps_core::fs_probe::{ConfigFile, read_config};
///
/// let directory = read_config(&std::env::temp_dir());
/// assert_matches!(directory, ConfigFile::Unreadable);
/// ```
#[must_use]
pub fn read_config(path: &Path) -> ConfigFile {
    if !may_exist(path) {
        return ConfigFile::Missing;
    }
    let regular = std::fs::canonicalize(path)
        .ok()
        .filter(|target| std::fs::metadata(target).is_ok_and(|metadata| metadata.is_file()));
    let Some(target) = regular else {
        return ConfigFile::Unreadable;
    };
    match super::read_to_string_capped_regular_no_follow(&target, MAX_CONFIG_BYTES) {
        Ok(Some(text)) => ConfigFile::Text(text),
        Ok(None) | Err(_) => ConfigFile::Unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_leaves_out_the_text() {
        let file = ConfigFile::Text("index-url = https://user:hunter2@r.example/".to_string());

        assert_eq!(format!("{file:?}"), "Text(..)");
    }
}
