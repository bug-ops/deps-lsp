use serde_json::{Value, json};

use crate::harness::{OFFLINE, Server, Setup, Tree};

const PACKAGE_JSON: &str = r#"{"name":"a","dependencies":{"left-pad":"^1.0.0"}}"#;

struct Fixture {
    root: Tree,
    outside: Tree,
    server: Server,
}

fn fixture() -> Fixture {
    let root = Tree::new();
    let outside = Tree::new();
    outside.write("package.json", PACKAGE_JSON);
    root.write("package.json", PACKAGE_JSON);
    root.write("sub/notes.txt", "not a manifest");
    let server = Setup::new(&root.path).config(OFFLINE).start();
    Fixture {
        root,
        outside,
        server,
    }
}

impl Fixture {
    /// Both path-taking tools share one containment check.
    fn rejected(&mut self, path: &str, expected: &str) {
        let calls: [(&str, Value); 2] = [
            ("check_manifest", json!({"source": {"path": path}})),
            (
                "suggest_update",
                json!({"path": path, "package": "left-pad"}),
            ),
        ];
        for (tool, arguments) in calls {
            let (kind, message) = self.server.call(tool, arguments).failure();
            assert_eq!(kind, expected, "{tool} {path:?}: {message}");
            for directory in [&self.root.path, &self.outside.path] {
                assert!(
                    !message.contains(directory.to_str().expect("utf-8")),
                    "absolute path leaked: {message}"
                );
            }
        }
    }
}

#[test]
fn relative_and_absolute_paths_inside_the_root_are_read() {
    let mut f = fixture();
    let absolute = f.root.path.join("package.json");
    assert_eq!(f.server.check_path("package.json").ok()["ecosystem"], "npm");

    let body = f.server.check_path(absolute.to_str().expect("utf-8")).ok();

    assert_eq!(body["ecosystem"], "npm");
    assert!(
        !body
            .to_string()
            .contains(f.root.path.to_str().expect("utf-8")),
        "{body:#}"
    );
}

#[test]
fn lexical_escapes_are_refused() {
    let mut f = fixture();
    let outside_name = f
        .outside
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .expect("name")
        .to_owned();
    let absolute = f.outside.path.join("package.json");

    f.rejected(absolute.to_str().expect("utf-8"), "outside_workspace");
    f.rejected(
        &format!("../{outside_name}/package.json"),
        "outside_workspace",
    );
}

#[test]
fn unusable_targets_get_their_own_kind() {
    let mut f = fixture();

    f.rejected("", "invalid_input");
    f.rejected("a\0b", "invalid_input");
    f.rejected(&"a/".repeat(2049), "invalid_input");
    f.rejected("absent/package.json", "not_found");
    f.rejected("sub", "not_a_file");
    f.rejected("sub/notes.txt", "not_a_manifest");
}

#[test]
fn manifest_over_the_size_cap_is_refused() {
    let mut f = fixture();
    let big = f.root.write("big/package.json", "{}");
    std::fs::File::options()
        .write(true)
        .open(&big)
        .expect("open")
        .set_len(10_000_001)
        .expect("grow");

    f.rejected("big/package.json", "too_large");
}

#[cfg(unix)]
#[test]
fn symlinks_cannot_be_used_to_leave_the_root() {
    use std::os::unix::fs::symlink;

    let mut f = fixture();
    let secret = f.outside.path.join("package.json");
    std::fs::create_dir_all(f.root.path.join("link")).expect("mkdir");
    symlink(&secret, f.root.path.join("link/package.json")).expect("file link");
    symlink(&f.outside.path, f.root.path.join("dirlink")).expect("dir link");

    f.rejected("link/package.json", "symlink_refused");
    f.rejected("dirlink/package.json", "outside_workspace");
}
