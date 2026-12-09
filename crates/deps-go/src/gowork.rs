//! `go.work` replacements that override a module's own `go.mod` (#2498).
//!
//! A module replacement is checked as the version in the build; a directory replacement has no
//! version, so the caller reports the requirement as not checked.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use deps_core::fs_probe::{config_ancestors, lexically_normalize, read_to_string_capped};
use url::Url;

use crate::parser::{MAX_REPLACE_PATH_LENGTH, is_filesystem_replace_target};
use crate::registry::{MAX_MODULE_PATH_LENGTH, MAX_VERSION_LENGTH};

/// File name of a Go workspace file.
pub(crate) const GO_WORK: &str = "go.work";

/// The largest `go.work` read.
const MAX_GO_WORK_BYTES: u64 = 1024 * 1024;

/// Which workspace file the go command uses, from `GOWORK`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum GoWorkSetting {
    /// The nearest `go.work` above the module.
    #[default]
    Search,
    /// `GOWORK=off`.
    Off,
    /// `GOWORK` names the file.
    File(PathBuf),
}

impl GoWorkSetting {
    pub(crate) fn from_value(value: &str) -> Self {
        match value {
            "" | "auto" => Self::Search,
            "off" => Self::Off,
            path => lexically_normalize(Path::new(path)).map_or(Self::Search, Self::File),
        }
    }
}

/// What a `go.work` replacement builds instead of the replaced module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkTarget {
    /// Another module version.
    Module { module: String, version: String },
    /// A directory, or a target too long to keep whole.
    Path(String),
}

/// The `replace` directives of a workspace file.
#[derive(Debug, Default)]
pub(crate) struct WorkReplacements(HashMap<(String, Option<String>), WorkTarget>);

impl WorkReplacements {
    /// The replacement of `module` at `version`: one naming that version wins over one naming
    /// none.
    pub(crate) fn target_for(&self, module: &str, version: Option<&str>) -> Option<&WorkTarget> {
        let key = |version: Option<&str>| (module.to_owned(), version.map(str::to_owned));
        version
            .and_then(|version| self.0.get(&key(Some(version))))
            .or_else(|| self.0.get(&key(None)))
    }

    /// Records the directive `operands` (`old [version] => new [version]`).
    fn insert(&mut self, operands: &str) {
        let Some((old, new)) = operands.split_once("=>") else {
            return;
        };
        let mut old = old.split_whitespace();
        let mut new = new.split_whitespace();
        let (Some(module), Some(target)) = (old.next(), new.next()) else {
            return;
        };
        let target = match new.next() {
            _ if is_filesystem_replace_target(target) => path_target(target),
            Some(version)
                if target.len() <= MAX_MODULE_PATH_LENGTH
                    && version.len() <= MAX_VERSION_LENGTH =>
            {
                WorkTarget::Module {
                    module: target.to_owned(),
                    version: version.to_owned(),
                }
            }
            Some(_) => path_target(target),
            None => return,
        };
        self.0
            .insert((module.to_owned(), old.next().map(str::to_owned)), target);
    }
}

fn path_target(path: &str) -> WorkTarget {
    let cut = path.floor_char_boundary(MAX_REPLACE_PATH_LENGTH);
    WorkTarget::Path(path.get(..cut).unwrap_or_default().to_owned())
}

/// The replacements of the workspace file that `use`s the directory of `go_mod`.
pub(crate) fn replacements(go_mod: &Url, setting: &GoWorkSetting) -> WorkReplacements {
    let Some(module_dir) = go_mod
        .to_file_path()
        .ok()
        .and_then(|path| lexically_normalize(path.parent()?))
    else {
        return WorkReplacements::default();
    };
    let found = match setting {
        GoWorkSetting::Off => None,
        GoWorkSetting::File(path) => Some((path.clone(), read(path))),
        // Like `go`, stop at the nearest file even when it cannot be used.
        GoWorkSetting::Search => config_ancestors(&module_dir).find_map(|dir| {
            let path = dir.join(GO_WORK);
            match read(&path) {
                WorkFile::Absent => None,
                file => Some((path, file)),
            }
        }),
    };
    let Some((path, WorkFile::Content(content))) = found else {
        return WorkReplacements::default();
    };
    let work = parse(&content);
    let uses_module = path.parent().is_some_and(|root| {
        work.uses
            .iter()
            .any(|used| lexically_normalize(&root.join(used)).as_ref() == Some(&module_dir))
    });
    if uses_module {
        work.replaced
    } else {
        WorkReplacements::default()
    }
}

/// A candidate workspace file.
enum WorkFile {
    Absent,
    /// Present, but unreadable or over [`MAX_GO_WORK_BYTES`].
    Unusable,
    Content(String),
}

fn read(path: &Path) -> WorkFile {
    match read_to_string_capped(path, MAX_GO_WORK_BYTES) {
        Ok(Some(content)) => WorkFile::Content(content),
        Ok(None) => {
            tracing::warn!("go.work is too large and is ignored");
            WorkFile::Unusable
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::IsADirectory
            ) =>
        {
            WorkFile::Absent
        }
        Err(error) => {
            tracing::warn!(%error, "could not read go.work");
            WorkFile::Unusable
        }
    }
}

#[derive(Debug, Default)]
struct GoWork {
    uses: Vec<String>,
    replaced: WorkReplacements,
}

#[derive(Debug, Clone, Copy)]
enum Directive {
    Use,
    Replace,
}

fn parse(content: &str) -> GoWork {
    let mut work = GoWork::default();
    let mut block = None;
    for line in content.lines() {
        let line = crate::parser::unquote_tokens(line);
        let code = crate::parser::strip_line_comment(&line).trim();
        if block.is_some() && code.starts_with(')') {
            block = None;
            continue;
        }
        let (directive, operands) = match block {
            Some(directive) => (directive, code),
            None => {
                let mut words = code.splitn(2, char::is_whitespace);
                let directive = match words.next() {
                    Some("use" | "use(") => Directive::Use,
                    Some("replace" | "replace(") => Directive::Replace,
                    _ => continue,
                };
                let operands = words.next().unwrap_or_default().trim();
                if operands == "(" || code.ends_with('(') {
                    block = Some(directive);
                    continue;
                }
                (directive, operands)
            }
        };
        let Some(first) = operands.split_whitespace().next() else {
            continue;
        };
        match directive {
            Directive::Use => work.uses.push(first.to_owned()),
            Directive::Replace => work.replaced.insert(operands),
        }
    }
    work
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_line_and_block_directives() {
        let work = parse(
            "go 1.22\n\nuse (\n\t.\n\t\"./tools\" // helper\n)\nuse ./other\n\
             replace a.example/x => a.example/x v1.0.0\n\
             replace (\n\tb.example/y v1.0.0 => ../y\n)\n",
        );
        assert_eq!(work.uses, [".", "./tools", "./other"]);
        assert_eq!(
            work.replaced.target_for("a.example/x", Some("v0.1.0")),
            Some(&WorkTarget::Module {
                module: "a.example/x".to_owned(),
                version: "v1.0.0".to_owned()
            })
        );
        assert_eq!(
            work.replaced.target_for("b.example/y", Some("v1.0.0")),
            Some(&WorkTarget::Path("../y".to_owned()))
        );
        assert_eq!(
            work.replaced.target_for("b.example/y", Some("v2.0.0")),
            None
        );
    }

    #[test]
    fn replacements_apply_only_to_a_used_module_directory() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(GO_WORK),
            "use ./app\nreplace a.example/x => a.example/x v1.0.0\n",
        )
        .unwrap();
        let uri = |dir: &str| Url::from_file_path(root.path().join(dir).join("go.mod")).unwrap();

        let found = |dir: &str, setting: &GoWorkSetting| {
            replacements(&uri(dir), setting)
                .target_for("a.example/x", None)
                .is_some()
        };

        assert!(found("app", &GoWorkSetting::Search));
        assert!(!found("other", &GoWorkSetting::Search));
        assert!(!found("app", &GoWorkSetting::Off));
    }

    #[test]
    fn an_oversized_nearest_file_hides_a_farther_one() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("app");
        std::fs::create_dir(&app).unwrap();
        std::fs::write(
            root.path().join(GO_WORK),
            "use ./app\nreplace a.example/x => ../x\n",
        )
        .unwrap();
        let oversized = usize::try_from(MAX_GO_WORK_BYTES).unwrap() + 1;
        std::fs::write(app.join(GO_WORK), " ".repeat(oversized)).unwrap();
        let uri = Url::from_file_path(app.join("go.mod")).unwrap();

        let found = replacements(&uri, &GoWorkSetting::Search);

        assert_eq!(found.target_for("a.example/x", None), None);
    }

    #[test]
    fn gowork_values() {
        assert_eq!(GoWorkSetting::from_value("off"), GoWorkSetting::Off);
        assert_eq!(GoWorkSetting::from_value(""), GoWorkSetting::Search);
    }
}
