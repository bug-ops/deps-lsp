//! #2433 & #2550 acceptance:
//! - #2433: settings files more than 4 ancestor directories above a declared catalog (up to 64)
//!   must still govern that catalog's repository routing and claim status.
//! - #2550: remote `apply from:` scripts (`https://...`, direct or templated) must fail closed by
//!   default so dependencies in the build script are not looked up on public registries.

#![expect(clippy::expect_used, reason = "test code")]

use std::path::PathBuf;
use std::sync::Arc;

use deps_core::parser::DependencySource;
use deps_core::{EcosystemBase, HttpCache, TypedEcosystem};
use deps_gradle::GradleEcosystem;

fn write_file(path: &std::path::Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, content).expect("write");
}

fn ecosystem() -> GradleEcosystem {
    GradleEcosystem::new(Arc::new(HttpCache::new()))
}

// #2433: depth > 4 settings-bearing ancestors & 3-level forward sibling governance
#[tokio::test]
async fn settings_file_five_ancestors_up_and_three_levels_down_govern_declared_catalog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");

    let catalog_rel = "n1/n2/n3/n4/libs.versions.toml";
    let root_settings = format!(
        "dependencyResolutionManagement {{\n    repositories {{\n        maven {{\n            url 'https://p.example.invalid/m2'\n            content {{ includeGroup 'com.acme' }}\n        }}\n    }}\n    versionCatalogs {{\n        create('libs') {{\n            from(files('{catalog_rel}'))\n        }}\n    }}\n}}\n"
    );
    write_file(&root.join("settings.gradle"), &root_settings);
    for nested in [
        "n1/settings.gradle",
        "n1/n2/settings.gradle",
        "n1/n2/n3/settings.gradle",
        "n1/n2/n3/n4/settings.gradle",
    ] {
        write_file(&root.join(nested), "rootProject.name = 'nested'\n");
    }

    let catalog_path: PathBuf = root.join(catalog_rel);
    let catalog_content = "[libraries]\nsecret = \"com.acme:secret:1.0.0\"\n";
    write_file(&catalog_path, catalog_content);

    assert!(
        deps_gradle::settings_declare_catalog(&catalog_path, None),
        "5th settings-bearing ancestor must still claim declared catalog"
    );

    let uri = url::Url::from_file_path(&catalog_path).expect("catalog uri");
    let parsed = ecosystem()
        .parse(catalog_content, &uri)
        .await
        .expect("parse catalog");
    assert_eq!(parsed.dependencies.len(), 1);
    assert!(
        !matches!(parsed.dependencies[0].source, DependencySource::Registry),
        "com.acme:secret must stay off public Registry when governed 5 settings-ancestors up: {:?}",
        parsed.dependencies[0].source
    );

    // Kotlin DSL: an unrouted name, claimed below five intermediate settings files.
    let kts_dir = tempfile::tempdir().expect("tempdir");
    let kts_root = kts_dir.path().canonicalize().expect("canonical");
    let kts_catalog_rel = "a/b/c/d/e/deps.toml";
    write_file(
        &kts_root.join("settings.gradle.kts"),
        &format!(
            "dependencyResolutionManagement {{\n    versionCatalogs {{\n        create(\"deps\") {{\n            from(files(\"{kts_catalog_rel}\"))\n        }}\n    }}\n}}\n"
        ),
    );
    for nested in ["a", "a/b", "a/b/c", "a/b/c/d", "a/b/c/d/e"] {
        write_file(
            &kts_root.join(nested).join("settings.gradle.kts"),
            "rootProject.name = \"nested\"\n",
        );
    }
    let kts_catalog = kts_root.join(kts_catalog_rel);
    write_file(&kts_catalog, "[libraries]\n");
    assert!(
        ecosystem().claims_unrouted_manifest(&kts_catalog, None),
        ".kts catalog below five settings-bearing ancestors must still be claimed"
    );

    // Also check forward governance 3 levels below a shared ancestor.
    let sibling_dir = tempfile::tempdir().expect("tempdir");
    let sibling_root = sibling_dir.path().canonicalize().expect("canonical");
    let shared_catalog = sibling_root.join("shared/libs.versions.toml");
    write_file(&shared_catalog, catalog_content);
    write_file(
        &sibling_root.join("a/b/c/settings.gradle"),
        "dependencyResolutionManagement {\n    repositories {\n        maven {\n            url 'https://p.example.invalid/m2'\n            content { includeGroup 'com.acme' }\n        }\n    }\n    versionCatalogs {\n        create('libs') {\n            from(files('../../../shared/libs.versions.toml'))\n        }\n    }\n}\n",
    );
    let shared_uri = url::Url::from_file_path(&shared_catalog).expect("shared uri");
    let parsed_shared = ecosystem()
        .parse(catalog_content, &shared_uri)
        .await
        .expect("parse shared catalog");
    assert!(
        !matches!(
            parsed_shared.dependencies[0].source,
            DependencySource::Registry
        ),
        "forward settings 3 levels below ancestor must govern shared catalog: {:?}",
        parsed_shared.dependencies[0].source
    );
}

// #2550: direct remote `apply from:` fail-closed default
#[tokio::test]
async fn direct_remote_apply_from_fails_closed_for_dependencies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");

    let build_content = "apply from: 'https://h.example.invalid/repos.gradle'\ndependencies {\n    implementation 'com.acme:secret:1.0.0'\n}\n";
    let build_path = root.join("build.gradle");
    write_file(&build_path, build_content);

    let uri = url::Url::from_file_path(&build_path).expect("build uri");
    let parsed = ecosystem()
        .parse(build_content, &uri)
        .await
        .expect("parse build.gradle");
    assert_eq!(parsed.dependencies.len(), 1);
    assert!(
        !matches!(parsed.dependencies[0].source, DependencySource::Registry),
        "remote apply from: must fail closed so com.acme:secret is not DependencySource::Registry: {:?}",
        parsed.dependencies[0].source
    );
}

// #2550: computed/templated remote `apply from:` and Kotlin DSL `apply(from = ...)` fail-closed
#[tokio::test]
async fn templated_and_kotlin_remote_apply_from_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");

    let groovy_templated = "def repoScript = 'https://h.example.invalid/repos.gradle'\napply from: repoScript\ndependencies {\n    implementation 'com.acme:secret:1.0.0'\n}\n";
    let groovy_path = root.join("sub1/build.gradle");
    write_file(&groovy_path, groovy_templated);

    let groovy_uri = url::Url::from_file_path(&groovy_path).expect("groovy uri");
    let parsed_groovy = ecosystem()
        .parse(groovy_templated, &groovy_uri)
        .await
        .expect("parse groovy");
    assert!(
        !matches!(
            parsed_groovy.dependencies[0].source,
            DependencySource::Registry
        ),
        "templated remote apply from: must fail closed: {:?}",
        parsed_groovy.dependencies[0].source
    );

    let kts_remote = "apply(from = \"https://h.example.invalid/repos.gradle.kts\")\ndependencies {\n    implementation(\"com.acme:secret:1.0.0\")\n}\n";
    let kts_path = root.join("sub2/build.gradle.kts");
    write_file(&kts_path, kts_remote);

    let kts_uri = url::Url::from_file_path(&kts_path).expect("kts uri");
    let parsed_kts = ecosystem()
        .parse(kts_remote, &kts_uri)
        .await
        .expect("parse kts");
    assert!(
        !matches!(
            parsed_kts.dependencies[0].source,
            DependencySource::Registry
        ),
        "Kotlin remote apply(from = ...) must fail closed: {:?}",
        parsed_kts.dependencies[0].source
    );
}
