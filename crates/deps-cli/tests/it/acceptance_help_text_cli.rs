//! Acceptance tests (tester-owned) for #2654: help text holds no internal references.

#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

fn help(subcommand: &[&str]) -> String {
    let output = isolate::deps_cli::<std::process::Command>()
        .args(subcommand)
        .arg("--help")
        .output()
        .expect("run deps-cli");
    assert!(output.status.success(), "{subcommand:?}");
    String::from_utf8(output.stdout).expect("utf-8")
}

/// Whether `text` holds `prefix` followed by a digit.
fn numbered(text: &str, prefix: &str) -> bool {
    text.match_indices(prefix).any(|(at, _)| {
        text.get(at + prefix.len()..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|c| c.is_ascii_digit())
    })
}

fn assert_user_facing(subcommand: &[&str]) {
    let text = help(subcommand);
    for word in ["FR-", "NFR-", "recommended_fix", "normalize_package_name"] {
        assert!(!text.contains(word), "{subcommand:?} shows {word}: {text}");
    }
    for prefix in ["#", "spec "] {
        assert!(
            !numbered(&text, prefix),
            "{subcommand:?} shows {prefix}<number>: {text}"
        );
    }
}

#[test]
fn test_help_update_holds_no_internal_references() {
    assert_user_facing(&["update"]);
}

#[test]
fn test_help_check_and_top_level_hold_no_internal_references() {
    assert_user_facing(&[]);
    assert_user_facing(&["check"]);
}
