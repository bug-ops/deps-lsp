//! Directory spellings shared by the `deps-cli` path sinks.

use std::path::Path;

/// `dir`, or `.` when `dir` is empty, so a directory never renders or resolves as an empty path.
pub(crate) fn dir_or_dot(dir: &Path) -> &Path {
    if dir.is_empty() { Path::new(".") } else { dir }
}

/// The directory holding `file`, or `.` for a bare file name.
pub(crate) fn parent_dir_or_dot(file: &Path) -> &Path {
    file.parent().map_or(Path::new("."), dir_or_dot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_directory_is_dot() {
        assert_eq!(dir_or_dot(Path::new("")), Path::new("."));
        assert_eq!(dir_or_dot(Path::new("sub")), Path::new("sub"));
    }

    #[test]
    fn a_bare_file_name_has_dot_as_its_directory() {
        assert_eq!(parent_dir_or_dot(Path::new("deps.toml")), Path::new("."));
        assert_eq!(parent_dir_or_dot(Path::new("a/deps.toml")), Path::new("a"));
    }
}
