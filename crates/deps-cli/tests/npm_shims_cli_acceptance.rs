//! #2549 acceptance: global npm config behind version-manager shims (Volta, mise, asdf) or
//! without `node` on `PATH` (nvm) is located at `ConfigTier::Project`, preventing private scoped
//! package names from leaking to the public npm registry.

#![cfg(all(unix, feature = "npm", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

use std::path::Path;
use std::process::Output;

fn write_file(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, content).expect("write file");
}

fn setup_project(root: &Path) {
    write_file(
        &root.join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"@corp/secret":"1.0.0"}}"#,
    );
}

struct MockHarness {
    _public_npm: mockito::ServerGuard,
    public_leak_guard: mockito::Mock,
    _osv: mockito::ServerGuard,
    output: Output,
}

async fn run_check_against_mocks(project: &Path, home: &Path, path_env: &str) -> MockHarness {
    let mut public_npm = mockito::Server::new_async().await;
    let public_leak_guard = public_npm
        .mock("GET", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;

    let mut osv = mockito::Server::new_async().await;
    let _osv_batch = osv
        .mock("POST", "/v1/querybatch")
        .with_status(200)
        .with_body(r#"{"results":[{"vulns":[]}]}"#)
        .expect_at_least(0)
        .create_async()
        .await;

    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_deps-cli"));
    cmd.args([
        "check",
        "--cache-persistence",
        "memory",
        "--format",
        "json",
        "--fail-on",
        "unchecked",
        "package.json",
    ])
    .current_dir(project)
    .env_remove("PREFIX")
    .env_remove("NPM_CONFIG_PREFIX")
    .env_remove("NPM_CONFIG_GLOBALCONFIG")
    .env_remove("NPM_CONFIG_USERCONFIG")
    .env_remove("npm_config_prefix")
    .env_remove("npm_config_globalconfig")
    .env_remove("npm_config_userconfig")
    .env_remove("VOLTA_HOME")
    .env_remove("ASDF_DATA_DIR")
    .env_remove("MISE_DATA_DIR")
    .env_remove("FNM_DIR")
    .env_remove("NVM_DIR")
    .env_remove("HTTP_PROXY")
    .env_remove("http_proxy")
    .env_remove("https_proxy")
    .env_remove("ALL_PROXY")
    .env_remove("all_proxy")
    .env("HOME", home)
    .env("XDG_DATA_HOME", home.join(".local/share"))
    .env("XDG_CONFIG_HOME", home.join(".config"))
    .env("PATH", path_env)
    .env("DEPS_OSV_BASE_URL", osv.url())
    .env("DEPS_CLI_TEST_NPM_PUBLIC_BASE", public_npm.url())
    .env("HTTPS_PROXY", "http://127.0.0.1:9")
    .env("NO_PROXY", "127.0.0.1,localhost")
    .env("no_proxy", "127.0.0.1,localhost");

    let output = cmd.output().expect("run deps-cli");
    MockHarness {
        _public_npm: public_npm,
        public_leak_guard,
        _osv: osv,
        output,
    }
}

#[tokio::test]
async fn volta_shim_locates_global_npmrc_and_withholds_private_scope_from_public_registry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let project = root.join("project");
    let home = root.join("home");
    setup_project(&project);

    let shim = home.join(".volta/bin/node");
    let shim_bin = home.join(".volta/bin/volta-shim");
    write_file(&shim_bin, "#!/bin/sh\n");
    std::fs::create_dir_all(shim.parent().expect("parent")).expect("mkdir");
    std::os::unix::fs::symlink(&shim_bin, &shim).expect("symlink");
    write_file(
        &home.join(".volta/tools/user/platform.json"),
        r#"{"node":{"runtime":"20.11.0","npm":"10.2.4"}}"#,
    );
    write_file(&home.join(".volta/tools/image/node/20.11.0/bin/node"), "");
    write_file(
        &home.join(".volta/tools/image/node/20.11.0/etc/npmrc"),
        "@corp:registry=https://npm.corp.invalid/\n",
    );

    let harness = run_check_against_mocks(
        &project,
        &home,
        home.join(".volta/bin").to_str().expect("utf8"),
    )
    .await;
    let stdout = String::from_utf8_lossy(&harness.output.stdout);
    let combined = format!(
        "{stdout}\n{}",
        String::from_utf8_lossy(&harness.output.stderr)
    );
    harness.public_leak_guard.assert_async().await;
    assert_eq!(harness.output.status.code(), Some(1), "{combined}");
    assert!(
        stdout.to_lowercase().contains("private"),
        "expected private registry unchecked gap for @corp/secret: {combined}"
    );
}

#[tokio::test]
async fn mise_shim_locates_global_npmrc_and_withholds_private_scope_from_public_registry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let project = root.join("project");
    let home = root.join("home");
    setup_project(&project);

    let mise_bin = home.join(".local/share/mise/bin/mise");
    write_file(&mise_bin, "#!/bin/sh\n");
    let shims = home.join(".local/share/mise/shims");
    std::fs::create_dir_all(&shims).expect("mkdir shims");
    std::os::unix::fs::symlink(&mise_bin, shims.join("node")).expect("symlink");
    write_file(
        &home.join(".config/mise/config.toml"),
        "[tools]\nnode = \"20.11.0\"\n",
    );
    write_file(
        &home.join(".local/share/mise/installs/node/20.11.0/bin/node"),
        "",
    );
    write_file(
        &home.join(".local/share/mise/installs/node/20.11.0/etc/npmrc"),
        "@corp:registry=https://npm.corp.invalid/\n",
    );

    let harness = run_check_against_mocks(&project, &home, shims.to_str().expect("utf8")).await;
    let stdout = String::from_utf8_lossy(&harness.output.stdout);
    let combined = format!(
        "{stdout}\n{}",
        String::from_utf8_lossy(&harness.output.stderr)
    );
    harness.public_leak_guard.assert_async().await;
    assert_eq!(harness.output.status.code(), Some(1), "{combined}");
    assert!(
        stdout.to_lowercase().contains("private"),
        "expected private registry unchecked gap for @corp/secret: {combined}"
    );
}

#[tokio::test]
async fn asdf_shim_locates_global_npmrc_and_withholds_private_scope_from_public_registry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let project = root.join("project");
    let home = root.join("home");
    setup_project(&project);

    let shims = home.join(".asdf/shims");
    write_file(&shims.join("node"), "#!/bin/sh\n");
    write_file(&home.join(".tool-versions"), "nodejs 20.11.0\n");
    write_file(&home.join(".asdf/installs/nodejs/20.11.0/bin/node"), "");
    write_file(
        &home.join(".asdf/installs/nodejs/20.11.0/etc/npmrc"),
        "@corp:registry=https://npm.corp.invalid/\n",
    );

    let harness = run_check_against_mocks(&project, &home, shims.to_str().expect("utf8")).await;
    let stdout = String::from_utf8_lossy(&harness.output.stdout);
    let combined = format!(
        "{stdout}\n{}",
        String::from_utf8_lossy(&harness.output.stderr)
    );
    harness.public_leak_guard.assert_async().await;
    assert_eq!(harness.output.status.code(), Some(1), "{combined}");
    assert!(
        stdout.to_lowercase().contains("private"),
        "expected private registry unchecked gap for @corp/secret: {combined}"
    );
}

#[tokio::test]
async fn nvm_without_node_on_path_locates_global_npmrc_and_withholds_private_scope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let project = root.join("project");
    let home = root.join("home");
    setup_project(&project);

    write_file(&home.join(".nvm/alias/default"), "v20.11.0\n");
    write_file(&home.join(".nvm/versions/node/v20.11.0/bin/node"), "");
    write_file(
        &home.join(".nvm/versions/node/v20.11.0/etc/npmrc"),
        "@corp:registry=https://npm.corp.invalid/\n",
    );

    let harness = run_check_against_mocks(&project, &home, "").await;
    let stdout = String::from_utf8_lossy(&harness.output.stdout);
    let combined = format!(
        "{stdout}\n{}",
        String::from_utf8_lossy(&harness.output.stderr)
    );
    harness.public_leak_guard.assert_async().await;
    assert_eq!(harness.output.status.code(), Some(1), "{combined}");
    assert!(
        stdout.to_lowercase().contains("private"),
        "expected private registry unchecked gap for @corp/secret: {combined}"
    );
}
