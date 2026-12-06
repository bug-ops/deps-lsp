//! Protocol-level tests of Bun and Yarn catalog support (spec 106): catalog entries of a root
//! `package.json` (Bun) and of `.yarnrc.yml` (Yarn) are dependency documents answered at their
//! definition site, and a reference resolves against the definition that is open next to it
//! (FR-016, SC-005, SC-009).

#![expect(clippy::unwrap_used, reason = "test code over ASCII fixtures")]
#![expect(clippy::string_slice, reason = "test code over ASCII fixtures")]

use std::path::Path;

use tower_lsp_server::ls_types::{Position, Range, Uri};

use crate::pnpm_catalog_tests::seeded::{apply, install, messages, offline_backend, update_edits};
use crate::pnpm_catalog_tests::{hover_text, open};
use crate::server::Backend;

const SEED: [(&str, &str); 2] = [("left-pad", "1.3.0"), ("lodash", "4.18.1")];

const PNPM_FILE: &str = "catalog:\n  left-pad: 1.0.0\n";
const YARN_FILE: &str = "catalog:\n  left-pad: 1.0.0\n";
const BUN_TOP_LEVEL: &str = r#"{"catalog": {"left-pad": "1.0.0"}}"#;
const BUN_WORKSPACES: &str = r#"{"workspaces": {"catalog": {"left-pad": "1.0.0"}}}"#;
const BUN_ROOT_WITH_REFERENCE: &str = r#"{"workspaces": {"catalog": {"left-pad": "1.0.0"}}, "dependencies": {"left-pad": "catalog:"}}"#;
const MEMBER: &str = r#"{"dependencies": {"left-pad": "catalog:"}}"#;

fn position_of(text: &str, needle: &str, occurrence: usize) -> Position {
    let offset = text.match_indices(needle).nth(occurrence).unwrap().0;
    let line = text[..offset].matches('\n').count();
    let line_start = text[..offset].rfind('\n').map_or(0, |index| index + 1);
    Position::new(
        u32::try_from(line).unwrap(),
        u32::try_from(offset - line_start).unwrap(),
    )
}

fn test_root(dir: &tempfile::TempDir) -> std::path::PathBuf {
    // A canonical Windows path is verbatim (`\\?\C:\...`), which `Uri::from_file_path` cannot round-trip.
    if cfg!(windows) {
        dir.path().to_path_buf()
    } else {
        dir.path().canonicalize().unwrap()
    }
}

async fn installed(backend: &Backend, dir: &Path, file: &str, text: &str) -> Uri {
    install(backend, &dir.join(file), text, &SEED).await
}

/// SC-005: the same package declared in a pnpm, Bun (both sites) and Yarn catalog gets the same
/// diagnostic wording and hover.
#[test]
fn catalog_entry_wording_is_the_same_for_pnpm_bun_and_yarn() {
    deps_core::test_util::block_on_guarded(async {
        let (service, _socket) = offline_backend();
        let backend = service.inner();

        let mut per_source = Vec::new();
        for (file, text, entry_hover) in [
            ("pnpm-workspace.yaml", PNPM_FILE, "1.0.0"),
            (".yarnrc.yml", YARN_FILE, "1.0.0"),
            ("package.json", BUN_TOP_LEVEL, "1.0.0"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let uri = installed(backend, dir.path(), file, text).await;
            let diagnostics = messages(backend, &uri).await;
            let hover = hover_text(backend, &uri, position_of(text, entry_hover, 0))
                .await
                .unwrap_or_else(|| panic!("{file}: no hover on the catalog entry"));
            per_source.push((file, diagnostics, hover));
        }

        let (_, reference_diagnostics, reference_hover) = &per_source[0];
        for (file, diagnostics, hover) in &per_source[1..] {
            assert_eq!(diagnostics, reference_diagnostics, "{file}");
            assert_eq!(hover, reference_hover, "{file}");
        }
        insta::assert_snapshot!(
            "catalog_entry_wording",
            format!("{reference_diagnostics:#?}\n---\n{reference_hover}")
        );
    });
}

/// SC-002/FR-001: each Bun site and Yarn answer diagnostics and hover at the definition itself.
#[test]
fn definitions_answer_at_the_definition_site() {
    deps_core::test_util::block_on_guarded(async {
        let (service, _socket) = offline_backend();
        let backend = service.inner();

        for (file, text) in [
            ("package.json", BUN_TOP_LEVEL),
            ("package.json", BUN_WORKSPACES),
            (".yarnrc.yml", YARN_FILE),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let uri = installed(backend, dir.path(), file, text).await;

            let found = messages(backend, &uri).await;
            assert!(
                found.iter().any(|m| m.contains("1.3.0")),
                "{file} {text}: {found:?}"
            );
            let hover = hover_text(backend, &uri, position_of(text, "left-pad", 0))
                .await
                .unwrap_or_else(|| panic!("{file}: no hover"));
            assert!(hover.contains("left-pad"), "{hover}");
        }
    });
}

/// SC-004: the update action rewrites only the scalar of a Bun and a Yarn catalog entry.
#[test]
fn update_action_rewrites_only_the_catalog_scalar() {
    deps_core::test_util::block_on_guarded(async {
        for (file, text, expected) in [
            (
                "package.json",
                BUN_TOP_LEVEL,
                r#"{"catalog": {"left-pad": "1.3.0"}}"#,
            ),
            (".yarnrc.yml", YARN_FILE, "catalog:\n  left-pad: 1.3.0\n"),
        ] {
            // A fresh backend per case: a second document on one offline backend gets no code actions.
            let (service, _socket) = offline_backend();
            let backend = service.inner();
            let dir = tempfile::tempdir().unwrap();
            let uri = installed(backend, dir.path(), file, text).await;
            let start = position_of(text, "1.0.0", 0);
            let range = Range::new(start, Position::new(start.line, start.character + 5));

            let edits = update_edits(backend, &uri, range).await;

            let [edit] = edits.as_slice() else {
                panic!("{file}: exactly one edit expected: {edits:?}");
            };
            assert_eq!(apply(text, edit), expected, "{file}");
        }
    });
}

fn mentions_entry(message: &str) -> bool {
    message.contains("1.3.0")
}

/// FR-016/SC-009 (Bun): a root `package.json` that defines a catalog and references it reports
/// the entry once at the definition and once, with the `set in` suffix, at the reference.
#[test]
fn bun_root_defining_and_referencing_reports_the_entry_once_per_site() {
    deps_core::test_util::block_on_guarded(async {
        let (service, _socket) = offline_backend();
        let backend = service.inner();
        let dir = tempfile::tempdir().unwrap();

        let uri = installed(backend, dir.path(), "package.json", BUN_ROOT_WITH_REFERENCE).await;

        let found: Vec<_> = messages(backend, &uri)
            .await
            .into_iter()
            .filter(|m| mentions_entry(m))
            .collect();
        let at_reference: Vec<_> = found.iter().filter(|m| m.contains("(set in ")).collect();
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(at_reference.len(), 1, "{found:?}");
        assert!(
            at_reference[0].contains("package.json") && at_reference[0].contains("catalog default"),
            "{found:?}"
        );
    });
}

/// FR-016/SC-009 (Yarn): with `.yarnrc.yml` and its referencing member both open, the entry is
/// reported at the definition without a suffix and at the reference with one.
#[test]
fn yarn_definition_and_reference_open_together_are_reported_once_each() {
    deps_core::test_util::block_on_guarded(async {
        let (service, _socket) = offline_backend();
        let backend = service.inner();
        let dir = tempfile::tempdir().unwrap();

        let definition = installed(backend, dir.path(), ".yarnrc.yml", YARN_FILE).await;
        let reference = installed(backend, dir.path(), "package.json", MEMBER).await;

        let at_definition: Vec<_> = messages(backend, &definition)
            .await
            .into_iter()
            .filter(|m| mentions_entry(m))
            .collect();
        let at_reference: Vec<_> = messages(backend, &reference)
            .await
            .into_iter()
            .filter(|m| mentions_entry(m))
            .collect();
        assert_eq!(at_definition.len(), 1, "{at_definition:?}");
        assert!(!at_definition[0].contains("(set in "), "{at_definition:?}");
        assert_eq!(at_reference.len(), 1, "{at_reference:?}");
        assert!(
            at_reference[0].contains("(set in .yarnrc.yml, catalog default)"),
            "{at_reference:?}"
        );
    });
}

/// A reference with no definition anywhere reports the multi-site message and never tells a Bun
/// or Yarn project to create a `pnpm-workspace.yaml` alone (US-006).
#[test]
fn missing_definition_message_names_every_definition_site() {
    deps_core::test_util::block_on_guarded(async {
        let (service, _socket) = offline_backend();
        let backend = service.inner();
        let dir = tempfile::tempdir().unwrap();

        let uri = installed(backend, dir.path(), "package.json", MEMBER).await;

        let found = messages(backend, &uri).await;
        insta::assert_snapshot!("missing_definition_message", format!("{found:#?}"));
    });
}

#[test]
fn opened_yarn_rc_answers_hover_through_the_real_open_path() {
    deps_core::test_util::block_on_guarded(async {
        let dir = tempfile::tempdir().unwrap();
        let (service, _socket) = offline_backend();
        let backend = service.inner();

        let uri = open(backend, &dir.path().join(".yarnrc.yml"), "yaml", YARN_FILE).await;

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !backend
                .state()
                .with_document(&uri, |doc| {
                    matches!(
                        doc.loading_state(),
                        deps_core::LoadingState::Loaded | deps_core::LoadingState::Failed
                    )
                })
                .unwrap_or(false)
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("opened document load must settle before dropping snapshot_guard");

        let hover = hover_text(backend, &uri, position_of(YARN_FILE, "left-pad", 0))
            .await
            .expect("hover must fire on a Yarn catalog entry");
        assert!(hover.contains("left-pad"), "{hover}");
    });
}

#[test]
fn bun_and_yarn_catalog_hover_shows_usage_counts() {
    deps_core::test_util::block_on_guarded(async {
        let (service, _socket) = offline_backend();
        let backend = service.inner();

        // Bun workspaces.catalog usage count
        let bun_dir = tempfile::tempdir().unwrap();
        let bun_root = test_root(&bun_dir);
        let bun_pkg =
            r#"{"workspaces":{"packages":["packages/*"],"catalog":{"left-pad":"1.0.0"}}}"#;
        std::fs::create_dir_all(bun_root.join("packages/a")).unwrap();
        std::fs::write(bun_root.join("packages/a/package.json"), MEMBER).unwrap();
        let bun_uri = installed(backend, &bun_root, "package.json", bun_pkg).await;
        let bun_hover = hover_text(backend, &bun_uri, position_of(bun_pkg, "left-pad", 0))
            .await
            .expect("bun hover");
        assert!(
            bun_hover.contains("**Used by** 1 workspace package"),
            "{bun_hover}"
        );

        // Yarn .yarnrc.yml usage count via sibling package.json
        let yarn_dir = tempfile::tempdir().unwrap();
        let yarn_root = test_root(&yarn_dir);
        std::fs::create_dir_all(yarn_root.join("packages/a")).unwrap();
        std::fs::write(
            yarn_root.join("package.json"),
            r#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(yarn_root.join("packages/a/package.json"), MEMBER).unwrap();
        let yarn_uri = installed(backend, &yarn_root, ".yarnrc.yml", YARN_FILE).await;
        let yarn_hover = hover_text(backend, &yarn_uri, position_of(YARN_FILE, "left-pad", 0))
            .await
            .expect("yarn hover");
        assert!(
            yarn_hover.contains("**Used by** 1 workspace package"),
            "{yarn_hover}"
        );
    });
}

#[test]
fn bun_shadowed_top_level_catalog_omits_usage_line() {
    deps_core::test_util::block_on_guarded(async {
        let (service, _socket) = offline_backend();
        let backend = service.inner();
        let dir = tempfile::tempdir().unwrap();
        let root = test_root(&dir);

        let text = r#"{"workspaces":{"packages":["packages/*"],"catalog":{"lodash":"4.17.0"}},"catalog":{"left-pad":"1.0.0"}}"#;
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"dependencies":{"lodash":"catalog:","left-pad":"catalog:"}}"#,
        )
        .unwrap();
        let uri = installed(backend, &root, "package.json", text).await;

        let active_hover = hover_text(backend, &uri, position_of(text, "lodash", 0))
            .await
            .expect("active hover");
        assert!(
            active_hover.contains("**Used by** 1 workspace package"),
            "{active_hover}"
        );

        let shadowed_hover = hover_text(backend, &uri, position_of(text, "left-pad", 0))
            .await
            .expect("shadowed hover");
        assert!(
            !shadowed_hover.contains("Used by") && !shadowed_hover.contains("Not referenced"),
            "{shadowed_hover}"
        );
    });
}
