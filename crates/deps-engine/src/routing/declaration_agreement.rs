//! `check` (the `PyPI` parser) and `resolve_latest` (the routing oracle) agree on whether
//! pypi.org may be asked, for the declarations the manifest itself does not hold (#2660, #2651).

use std::path::Path;
use std::sync::Arc;

use deps_core::net_policy::MapEnv;
use deps_core::parser::DependencySource;
use deps_core::{Ecosystem, EcosystemId, HttpCache, PackageName};

use super::{Routing, RoutingOracle, RoutingScope};

const PACKAGE: &str = "zzcorp";
const CORP: &str = "https://i.corp.invalid/simple";

const PYPROJECT: &str =
    "[project]\nname = \"p\"\nversion = \"1\"\ndependencies = [\"zzcorp==1.0.0\"]\n";

/// What each side answers: whether pypi.org may be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Asked {
    check: bool,
    resolve_latest: bool,
}

const BOTH: Asked = Asked {
    check: true,
    resolve_latest: true,
};
const NEITHER: Asked = Asked {
    check: false,
    resolve_latest: false,
};
/// The one expected disagreement: the oracle refuses what the parser still asks.
const CHECK_ONLY: Asked = Asked {
    check: true,
    resolve_latest: false,
};

struct Case {
    label: &'static str,
    files: Vec<(&'static str, String)>,
    manifest: &'static str,
    expected: Asked,
}

async fn asked(root: &Path, manifest: &str) -> Asked {
    let path = root.join(manifest);
    let content = std::fs::read_to_string(&path).unwrap();
    let oracle = RoutingOracle::new(root.to_path_buf(), None, Arc::new(MapEnv::new()));
    let route = oracle.route(
        EcosystemId::Pypi,
        &PackageName::new(PACKAGE),
        RoutingScope::Manifest {
            path: &path,
            content: &content,
        },
    );
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(deps_pypi::PypiEcosystem::new(Arc::new(HttpCache::new())));
    let uri = url::Url::from_file_path(&path).unwrap();
    let parsed = ecosystem.parse_manifest(&content, &uri).await.unwrap();
    let dependencies = parsed.dependencies();
    let dependency = dependencies
        .iter()
        .find(|dependency| dependency.name().as_str() == PACKAGE)
        .unwrap();
    Asked {
        // Every alternate source of these fixtures ends at pypi.org.
        check: matches!(
            dependency.source(),
            DependencySource::Registry | DependencySource::AlternateRegistry { .. }
        ),
        resolve_latest: route != Routing::Private,
    }
}

fn included(declaration: &str, expected: Asked, label: &'static str) -> Case {
    Case {
        label,
        files: vec![
            ("requirements.txt", "-r inner.txt\nzzcorp==1.0.0\n".into()),
            ("inner.txt", format!("{declaration}\n")),
        ],
        manifest: "requirements.txt",
        expected,
    }
}

fn uv_root(index: &str, expected: Asked, label: &'static str) -> Case {
    Case {
        label,
        files: vec![
            (
                "pyproject.toml",
                format!("[tool.uv.workspace]\nmembers = [\"member\"]\n\n{index}"),
            ),
            ("member/pyproject.toml", PYPROJECT.into()),
        ],
        manifest: "member/pyproject.toml",
        expected,
    }
}

fn hatch(at: &'static str, body: &str, expected: Asked, label: &'static str) -> Case {
    Case {
        label,
        files: vec![
            ("member/pyproject.toml", PYPROJECT.into()),
            (at, body.into()),
        ],
        manifest: "member/pyproject.toml",
        expected,
    }
}

fn cases() -> Vec<Case> {
    let env = |name: &str, url: &str| format!("[envs.default.env-vars]\n{name} = \"{url}\"\n");
    let index = |url: &str, key: &str| format!("[[tool.uv.index]]\nurl = \"{url}\"\n{key}");
    vec![
        included(&format!("--extra-index-url {CORP}"), NEITHER, "extra"),
        included(&format!("--index-url {CORP}"), NEITHER, "index"),
        included("--find-links ./wheels", NEITHER, "find-links"),
        included("--no-index", NEITHER, "no-index"),
        included("--index-url https://pypi.org/simple", BOTH, "public index"),
        uv_root(&index(CORP, ""), NEITHER, "uv extra"),
        uv_root(&index(CORP, "default = true\n"), NEITHER, "uv default"),
        uv_root(
            &index("https://pypi.org/simple", "default = true\n"),
            BOTH,
            "uv public default",
        ),
        hatch(
            "member/hatch.toml",
            &env("PIP_INDEX_URL", CORP),
            NEITHER,
            "hatch index",
        ),
        hatch(
            "hatch.toml",
            &env("PIP_EXTRA_INDEX_URL", CORP),
            NEITHER,
            "hatch extra above",
        ),
        hatch(
            "member/hatch.toml",
            &env("PIP_INDEX_URL", "https://pypi.org/simple"),
            BOTH,
            "hatch public",
        ),
        hatch(
            "member/pyproject.toml",
            &format!(
                "{PYPROJECT}\n[tool.hatch.envs.default.env-vars]\nPIP_INDEX_URL = \"{CORP}\"\n"
            ),
            NEITHER,
            "inline hatch index",
        ),
        // Expected differences.
        // What cannot be read declares nothing to the parser, which notices it instead.
        hatch(
            "member/hatch.toml",
            "[envs",
            CHECK_ONLY,
            "hatch unparseable",
        ),
        Case {
            label: "a chain the manifest declares",
            files: vec![(
                "requirements.txt",
                format!("--extra-index-url {CORP}\nzzcorp==1.0.0\n"),
            )],
            manifest: "requirements.txt",
            expected: CHECK_ONLY,
        },
        Case {
            label: "a declared chain beside an included extra index",
            files: vec![
                (
                    "requirements.txt",
                    format!("--extra-index-url {CORP}\n-r inner.txt\nzzcorp==1.0.0\n"),
                ),
                ("inner.txt", format!("--extra-index-url {CORP}/other\n")),
            ],
            manifest: "requirements.txt",
            expected: CHECK_ONLY,
        },
        Case {
            label: "a declared chain an included index replaces",
            files: vec![
                (
                    "requirements.txt",
                    format!("--extra-index-url {CORP}\n-r inner.txt\nzzcorp==1.0.0\n"),
                ),
                ("inner.txt", format!("--index-url {CORP}/other\n")),
            ],
            manifest: "requirements.txt",
            expected: NEITHER,
        },
        Case {
            label: "an ancestor pyproject whose workspace does not hold the project",
            files: vec![
                (
                    "pyproject.toml",
                    format!(
                        "[tool.uv.workspace]\nmembers = [\"other\"]\n\n{}",
                        index(CORP, "")
                    ),
                ),
                ("member/pyproject.toml", PYPROJECT.into()),
            ],
            manifest: "member/pyproject.toml",
            expected: CHECK_ONLY,
        },
        Case {
            label: "a requirements file beside a hatch.toml",
            files: vec![
                ("requirements.txt", "zzcorp==1.0.0\n".into()),
                ("hatch.toml", env("PIP_INDEX_URL", CORP)),
            ],
            manifest: "requirements.txt",
            expected: CHECK_ONLY,
        },
        Case {
            label: "a Pipfile beside a hatch.toml",
            files: vec![
                ("Pipfile", "[packages]\nzzcorp = \"==1.0.0\"\n".into()),
                ("hatch.toml", env("PIP_INDEX_URL", CORP)),
            ],
            manifest: "Pipfile",
            expected: CHECK_ONLY,
        },
    ]
}

#[tokio::test]
async fn unread_declarations_are_judged_alike() {
    for case in cases() {
        let dir = tempfile::tempdir().unwrap();
        for (path, content) in &case.files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        assert_eq!(
            asked(dir.path(), case.manifest).await,
            case.expected,
            "{}",
            case.label
        );
    }
}
