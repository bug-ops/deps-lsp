//! #2208 acceptance (spec 051 T016): `deps-cli check` and `update` take
//! `--cache-persistence` and the `cache.persistence` configuration key, and `memory` leaves no
//! cache directory behind. Home and cache directories are temporary.

#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::path::Path;
use std::process::Output;

/// Runs `deps-cli <args> Cargo.toml` offline over an empty project in `root`, with `config` as
/// `deps.toml` when given.
fn run(root: &Path, config: Option<&str>, args: &[&str]) -> Output {
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n",
    )
    .expect("manifest");
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    let mut command = isolate::deps_cli::<std::process::Command>();
    command.args(args).arg("--offline");
    if let Some(config) = config {
        std::fs::write(root.join("explicit.toml"), config).expect("config");
        command.args(["--config", "explicit.toml"]);
    }
    command
        .arg("Cargo.toml")
        .current_dir(root)
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", &home)
        .output()
        .expect("run deps-cli")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn temp() -> tempfile::TempDir {
    tempfile::tempdir().expect("temp dir")
}

/// `update --offline` is refused by some option combinations, so `update` runs as a dry run.
const COMMANDS: [&[&str]; 2] = [&["check"], &["update", "--dry-run"]];

#[test]
fn flag_accepts_memory_and_disk_on_both_commands() {
    for command in COMMANDS {
        for value in ["memory", "disk"] {
            let root = temp();
            let args = [command, &["--cache-persistence", value]].concat();

            let output = run(root.path(), None, &args);

            assert_eq!(
                output.status.code(),
                Some(0),
                "{args:?}: {}",
                stderr(&output)
            );
        }
    }
}

#[test]
fn flag_rejects_any_other_value() {
    for command in COMMANDS {
        let root = temp();
        let args = [command, &["--cache-persistence", "off"]].concat();

        let output = run(root.path(), None, &args);

        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            stderr(&output).contains("memory"),
            "the accepted values are listed: {}",
            stderr(&output)
        );
    }
}

#[test]
fn memory_persistence_leaves_no_cache_directory() {
    for command in COMMANDS {
        let root = temp();
        let args = [command, &["--cache-persistence", "memory"]].concat();

        let output = run(root.path(), None, &args);

        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let home = root.path().join("home");
        assert!(
            std::fs::read_dir(&home).expect("home").next().is_none(),
            "{args:?} wrote under {}",
            home.display()
        );
    }
}

#[test]
fn config_key_is_accepted_and_validated() {
    for (value, code) in [("memory", 0), ("disk", 0), ("off", 2)] {
        let root = temp();
        let config = format!("[cache]\npersistence = \"{value}\"\n");

        let output = run(root.path(), Some(&config), &["check"]);

        assert_eq!(
            output.status.code(),
            Some(code),
            "{value}: {}",
            stderr(&output)
        );
    }
}
