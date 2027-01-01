//! #2382: a mutable-ref finding of a reusable-workflow call names its dependency.

#![cfg(feature = "github-actions")]

#[path = "../common/isolate.rs"]
mod isolate;

#[test]
fn reusable_workflow_mutable_ref_finding_names_the_dependency() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical tempdir");
    let workflows = root.join(".github/workflows");
    std::fs::create_dir_all(&workflows).expect("workflows dir");
    std::fs::write(
        workflows.join("ci.yml"),
        "on: push\njobs:\n  call:\n    uses: org/repo/.github/workflows/ci.yml@main\n",
    )
    .expect("manifest");
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["check", "--offline", "--format", "json"])
        .args(["--cache-persistence", "memory"])
        .arg(".github/workflows/ci.yml")
        .current_dir(&root)
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", &home)
        .output()
        .expect("run the real deps-cli binary");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json report");
    let findings = report["findings"].as_array().expect("findings");
    let mutable = findings
        .iter()
        .find(|finding| {
            finding["message"]
                .as_str()
                .is_some_and(|message| message.contains("reusable workflow"))
        })
        .unwrap_or_else(|| panic!("no mutable-ref finding: {stdout}"));
    assert_eq!(
        mutable["dependency_name"].as_str(),
        Some("org/repo"),
        "{stdout}"
    );
}
