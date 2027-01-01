//! Acceptance tests (tester-owned) for #2660, #2651 and #2641 through `deps-cli check`: index
//! declarations in other files keep names off pypi.org, and more operator settings are queried.

#![cfg(all(feature = "test-util", feature = "pypi"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Run, Sandbox, assert_all, forbid_public};

const INDEX: &str = "https://mirror.corp.invalid/simple";
const PAGE_PATH: &str = "/mirror.corp.invalid/simple/zzcorp/";
const PAGE: &str = r#"<!DOCTYPE html><html><body>
<a href="../../packages/zzcorp-1.0.0.tar.gz">zzcorp-1.0.0.tar.gz</a>
<a href="../../packages/zzcorp-2.0.0.tar.gz">zzcorp-2.0.0.tar.gz</a>
</body></html>"#;
const PYPROJECT: &str =
    "[project]\nname = \"p\"\nversion = \"1\"\ndependencies = [\"zzcorp==1.0.0\"]\n";

/// Checks the files and expects no request to any public service.
async fn assert_no_public_request(files: &[(&str, &str)], envs: &[(&str, &str)]) -> Run {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let sandbox = Sandbox::new();
    for (path, content) in files {
        sandbox.write(path, content);
    }
    let run = sandbox.check(&server.url(), envs).await;
    // `matched` of an `expect(0)` mock is true while nothing reached it.
    for mock in &public {
        assert!(
            mock.matched_async().await,
            "{files:?} {envs:?}: {}",
            run.all()
        );
    }
    assert_all(&public).await;
    run
}

/// Checks the files and expects the newer version from the operator's index only.
async fn assert_queried(files: &[(&str, &str)], envs: &[(&str, &str)]) {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = server
        .mock("GET", PAGE_PATH)
        .with_body(PAGE)
        .expect_at_least(1)
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    for (path, content) in files {
        sandbox.write(path, content);
    }
    let run = sandbox.check(&server.url(), envs).await;
    assert!(
        index.matched_async().await,
        "{files:?} {envs:?}: {}",
        run.all()
    );
    assert_all(&public).await;
    let found = run.findings("outdated");
    assert!(
        found.len() == 1 && found.iter().all(|f| f.contains("2.0.0")),
        "{files:?} {envs:?}: {}",
        run.all()
    );
}

/// #2660: an index, or no index, declared by an included requirements file.
#[tokio::test]
async fn test_check_included_requirements_declaration_stays_off_pypi() {
    for declaration in [
        "--extra-index-url https://i.corp.invalid/simple",
        "--index-url https://i.corp.invalid/simple",
        "--find-links https://i.corp.invalid/dist",
        "--no-index",
    ] {
        assert_no_public_request(
            &[
                ("project/requirements.txt", "-r inner.txt\nzzcorp==1.0.0\n"),
                ("project/inner.txt", &format!("{declaration}\n")),
            ],
            &[],
        )
        .await;
    }
}

/// #2660: an index declared by the uv workspace root.
#[tokio::test]
async fn test_check_uv_workspace_root_declaration_stays_off_pypi() {
    assert_no_public_request(
        &[
            (
                "pyproject.toml",
                "[tool.uv.workspace]\nmembers = [\"project\"]\n\n[[tool.uv.index]]\n\
                 name = \"corp\"\nurl = \"https://i.corp.invalid/simple\"\n",
            ),
            ("project/pyproject.toml", PYPROJECT),
        ],
        &[],
    )
    .await;
}

fn hatch_env(variable: &str) -> String {
    format!("[envs.default.env-vars]\n{variable} = \"https://internal.corp.invalid/simple\"\n")
}

/// #2660 and #2651: Hatch `env-vars`, in `pyproject.toml`, beside it and above it.
#[tokio::test]
async fn test_check_hatch_env_vars_declaration_stays_off_pypi() {
    let beside = hatch_env("PIP_INDEX_URL");
    let inline = format!(
        "{PYPROJECT}\n[tool.hatch.envs.default.env-vars]\nPIP_INDEX_URL = \"https://internal.corp.invalid/simple\"\n"
    );
    assert_no_public_request(&[("project/pyproject.toml", &inline)], &[]).await;
    for hatch in ["project/hatch.toml", "hatch.toml"] {
        assert_no_public_request(
            &[("project/pyproject.toml", PYPROJECT), (hatch, &beside)],
            &[],
        )
        .await;
    }
}

/// #2651: an index of `hatch.toml` keeps the operator index from being asked.
#[tokio::test]
async fn test_check_hatch_toml_declaration_blocks_the_operator_index() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = server.mock("GET", PAGE_PATH).expect(0).create_async().await;
    let sandbox = Sandbox::new();
    sandbox
        .write("project/pyproject.toml", PYPROJECT)
        .write("project/hatch.toml", &hatch_env("PIP_INDEX_URL"));

    let run = sandbox
        .check(&server.url(), &[("PIP_INDEX_URL", INDEX)])
        .await;

    index.assert_async().await;
    assert_all(&public).await;
    assert!(run.findings("outdated").is_empty(), "{}", run.all());
}

/// Checks the files with no operator setting and expects the pypi.org release and a note that
/// `unread` was not read.
async fn assert_looked_up_with_note(files: &[(&str, &str)], unread: &str) {
    let mut server = mockito::Server::new_async().await;
    let pypi = server
        .mock("GET", "/pypi.org/simple/zzcorp/")
        .with_body(
            r#"{"meta":{"api-version":"1.1"},"name":"zzcorp","versions":["1.0.0","2.0.0"],"files":[
            {"filename":"zzcorp-1.0.0.tar.gz","url":"https://files.pythonhosted.org/a","hashes":{}},
            {"filename":"zzcorp-2.0.0.tar.gz","url":"https://files.pythonhosted.org/b","hashes":{}}]}"#,
        )
        .expect_at_least(1)
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    for (path, content) in files {
        sandbox.write(path, content);
    }
    let run = sandbox.check(&server.url(), &[]).await;
    assert!(pypi.matched_async().await, "{files:?}: {}", run.all());
    let found = run.findings("outdated");
    assert!(
        found.len() == 1 && found.iter().all(|f| f.contains("2.0.0")),
        "{files:?}: {}",
        run.all()
    );
    let note = format!("{unread} was not read");
    assert!(run.all().contains(&note), "{files:?}: {}", run.all());
}

const UNPARSEABLE_HATCH: &str = "[envs.default.env-vars\n";

/// With no operator setting, a `hatch.toml` or an ancestor `pyproject.toml` that cannot be parsed
/// is named in a note and does not stop the lookup.
#[tokio::test]
async fn test_check_unparseable_toml_without_setting_is_looked_up_with_note() {
    for (file, content, unread) in [
        ("project/hatch.toml", UNPARSEABLE_HATCH, "hatch.toml"),
        ("hatch.toml", UNPARSEABLE_HATCH, "hatch.toml"),
        ("pyproject.toml", "[project\n", "pyproject.toml"),
    ] {
        assert_looked_up_with_note(
            &[("project/pyproject.toml", PYPROJECT), (file, content)],
            unread,
        )
        .await;
    }
}

/// With no operator setting, an include that is not followed or cannot be read is named in a
/// note and does not stop the lookup.
#[tokio::test]
async fn test_check_unread_include_without_setting_is_looked_up_with_note() {
    for include in ["https://h.corp.invalid/inner.txt", "${PINS_DIR}/inner.txt"] {
        assert_looked_up_with_note(
            &[(
                "project/requirements.txt",
                &format!("-r {include}\nzzcorp==1.0.0\n"),
            )],
            include,
        )
        .await;
    }
    // A directory in place of the included file cannot be read.
    assert_looked_up_with_note(
        &[
            ("project/requirements.txt", "-r inner.txt\nzzcorp==1.0.0\n"),
            ("project/inner.txt/keep", ""),
        ],
        "inner.txt",
    )
    .await;
}

/// A declaration that was seen still stops the lookup beside input that was not read.
#[tokio::test]
async fn test_check_seen_declaration_beside_unread_input_stays_off_pypi() {
    assert_no_public_request(
        &[(
            "project/requirements.txt",
            "-r https://h.corp.invalid/inner.txt\n--extra-index-url https://i.corp.invalid/simple\nzzcorp==1.0.0\n",
        )],
        &[],
    )
    .await;
}

/// With an operator setting, unread input leaves the package unresolved.
#[tokio::test]
async fn test_check_unread_input_with_operator_setting_stays_unresolved() {
    let cases: [&[(&str, &str)]; 2] = [
        &[
            ("project/pyproject.toml", PYPROJECT),
            ("project/hatch.toml", UNPARSEABLE_HATCH),
        ],
        &[(
            "project/requirements.txt",
            "-r https://h.corp.invalid/inner.txt\nzzcorp==1.0.0\n",
        )],
    ];
    for files in cases {
        let mut server = mockito::Server::new_async().await;
        let public = forbid_public(&mut server).await;
        let index = server.mock("GET", PAGE_PATH).expect(0).create_async().await;
        let sandbox = Sandbox::new();
        for (path, content) in files {
            sandbox.write(path, content);
        }

        let run = sandbox
            .check(&server.url(), &[("PIP_INDEX_URL", INDEX)])
            .await;

        index.assert_async().await;
        assert_all(&public).await;
        assert!(run.findings("outdated").is_empty(), "{}", run.all());
    }
}

/// #2641: a configuration file located by an environment variable, outside the project.
#[tokio::test]
async fn test_check_pip_config_file_outside_the_project_queries_its_index() {
    let conf = format!("[global]\nindex-url = {INDEX}\n");
    assert_queried(
        &[
            ("project/requirements.txt", "zzcorp==1.0.0\n"),
            ("home/custom/pip.conf", &conf),
        ],
        &[("PIP_CONFIG_FILE", "{root}/home/custom/pip.conf")],
    )
    .await;
}

/// #2641: `uv.toml` of the user and `UV_CONFIG_FILE`, both spellings, for both manifest kinds.
#[tokio::test]
async fn test_check_uv_toml_single_default_index_is_queried() {
    let plain = format!("index-url = \"{INDEX}\"\n");
    let table = format!("[[index]]\nname = \"corp\"\nurl = \"{INDEX}\"\ndefault = true\n");
    for config in [&plain, &table] {
        for (manifest, body) in [
            ("project/requirements.txt", "zzcorp==1.0.0\n"),
            ("project/pyproject.toml", PYPROJECT),
        ] {
            assert_queried(
                &[(manifest, body), ("home/.config/uv/uv.toml", config)],
                &[],
            )
            .await;
            assert_queried(
                &[(manifest, body), ("home/custom/uv.toml", config)],
                &[("UV_CONFIG_FILE", "{root}/home/custom/uv.toml")],
            )
            .await;
        }
    }
}

/// #2641: PDM settings move `pyproject.toml`.
#[tokio::test]
async fn test_check_pdm_settings_move_pyproject() {
    assert_queried(
        &[("project/pyproject.toml", PYPROJECT)],
        &[("PDM_PYPI_URL", INDEX)],
    )
    .await;
    let config = format!("[pypi]\nurl = \"{INDEX}\"\n");
    assert_queried(
        &[
            ("project/pyproject.toml", PYPROJECT),
            ("home/xdg/pdm/config.toml", &config),
        ],
        &[("XDG_CONFIG_HOME", "{root}/home/xdg")],
    )
    .await;
}

/// #2641: the Pipenv mirror moves a Pipfile with no source and one with only the public source.
#[tokio::test]
async fn test_check_pipenv_mirror_moves_pipfile() {
    let packages = "[packages]\nzzcorp = \"==1.0.0\"\n";
    let public_source = format!(
        "[[source]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\nverify_ssl = true\n\n{packages}"
    );
    for pipfile in [packages, &public_source] {
        assert_queried(
            &[("project/Pipfile", pipfile)],
            &[("PIPENV_PYPI_MIRROR", INDEX)],
        )
        .await;
    }
}
