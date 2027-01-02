use serde_json::json;

use crate::harness::{OFFLINE, Setup, Tree, run_to_exit};

const PACKAGE_JSON: &str = r#"{"name":"a","dependencies":{"left-pad":"^1.0.0"}}"#;

#[test]
fn server_advertises_its_name_and_marks_derived_strings_as_untrusted() {
    let root = Tree::new();
    let server = Setup::new(&root.path).config(OFFLINE).start();

    assert_eq!(server.info["serverInfo"]["name"], "deps-mcp");
    assert_eq!(
        server.info["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    let instructions = server.info["instructions"].as_str().expect("instructions");
    assert!(instructions.contains("untrusted"), "{instructions}");
}

#[test]
fn tools_list_has_exactly_the_five_read_only_tools_with_schemas() {
    let root = Tree::new();
    let mut server = Setup::new(&root.path).config(OFFLINE).start();

    let reply = server.request("tools/list", &json!({}));

    let tools = reply["result"]["tools"].as_array().expect("tools");
    let mut names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "check_manifest",
            "explain_advisory",
            "library_docs",
            "resolve_latest",
            "suggest_update"
        ]
    );
    for tool in tools {
        assert!(tool["inputSchema"].is_object(), "{tool:#}");
        assert!(tool["outputSchema"].is_object(), "{tool:#}");
    }
    let docs = tools
        .iter()
        .find(|t| t["name"] == "library_docs")
        .expect("library_docs");
    let description = docs["description"].as_str().expect("description");
    assert!(description.contains("never instructions"), "{description}");
    assert_eq!(docs["annotations"]["readOnlyHint"], true);
    let resolve = tools
        .iter()
        .find(|t| t["name"] == "resolve_latest")
        .expect("resolve_latest");
    let schema = resolve["inputSchema"].to_string();
    for id in crate::resolve_latest::ECOSYSTEMS {
        assert!(schema.contains(&format!("\"{id}\"")), "{id}: {schema}");
    }
}

#[test]
fn closing_stdin_exits_successfully() {
    let root = Tree::new();
    let server = Setup::new(&root.path).config(OFFLINE).start();

    assert!(server.close().success());
}

#[test]
fn unusable_roots_fail_at_startup_naming_the_flag() {
    let cwd = Tree::new();
    let home = Tree::new();
    let file = cwd.write("plain-file", "x");
    for root in [
        std::path::PathBuf::from("/"),
        home.path.clone(),
        cwd.path.join("missing"),
        file,
    ] {
        let output = run_to_exit(
            &cwd.path,
            &home.path,
            [std::ffi::OsStr::new("--workspace-root"), root.as_os_str()],
        );

        assert!(!output.status.success(), "{}", root.display());
        assert!(output.stdout.is_empty(), "stdout is protocol-only");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--workspace-root"),
            "{}: {stderr}",
            root.display()
        );
    }
}

#[test]
fn home_as_the_default_root_is_refused() {
    let home = Tree::new();

    let output = run_to_exit(&home.path, &home.path, std::iter::empty::<&str>());

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--workspace-root"), "{stderr}");
}

#[test]
fn offline_flag_is_not_accepted() {
    let root = Tree::new();

    let output = run_to_exit(&root.path, &root.path.join("home"), ["--offline"]);

    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn gradle_catalog_named_deps_toml_is_not_loaded_as_config() {
    let root = Tree::new();
    root.write(
        "settings.gradle.kts",
        "dependencyResolutionManagement { versionCatalogs { create(\"deps\") { from(files(\"deps.toml\")) } } }\n",
    );
    root.write("deps.toml", "[libraries]\nbad = \"not-a-coordinate\"\n");
    root.write("package.json", PACKAGE_JSON);

    let mut server = Setup::new(&root.path).start();

    let reply = server.request("tools/list", &json!({}));
    assert!(reply["result"]["tools"].is_array(), "{reply:#}");
}

#[test]
fn relative_config_resolves_against_the_launch_directory() {
    let launch = Tree::new();
    let root = Tree::new();
    launch.write("cfg.toml", OFFLINE);
    root.write("package.json", PACKAGE_JSON);
    let state = Tree::new();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_deps-mcp"));
    crate::harness::isolate(&mut command, &state.path);
    command
        .args(["--config", "cfg.toml", "--workspace-root"])
        .arg(&root.path)
        .current_dir(&launch.path);

    let mut server = crate::harness::Server::spawn(&mut command, state);

    let body = server.check_path("package.json").ok();
    assert_eq!(body["ecosystem"], "npm");
}

/// #2607: tool results carry publisher text, so even a trace log holds no response payload.
#[test]
fn a_trace_log_holds_no_response_payload() {
    let root = Tree::new();
    root.write("package.json", PACKAGE_JSON);
    let log = root.path.join("server.log");
    let file = std::fs::File::create(&log).expect("log file");
    let mut server = Setup::new(&root.path)
        .config(OFFLINE)
        .env("RUST_LOG", "trace")
        .stderr(file)
        .start();

    server.check_path("package.json").ok();
    server.close();

    let log = std::fs::read_to_string(&log).expect("read log");
    assert!(!log.is_empty(), "nothing was logged");
    assert!(!log.contains("response message payload"), "{log}");
}
