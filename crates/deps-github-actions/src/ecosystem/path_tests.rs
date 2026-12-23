//! Tests for tag-required workflows (#2411), called-path checks (#2410) and the offline
//! reusable-workflow message (#2409).

use std::sync::Arc;

use deps_core::lsp_helpers::{DiagnosticSeverities, ProbePhase};
use deps_core::test_util::recognised;
use deps_core::{ConcreteVersion, Dependency, ParsedView, TypedEcosystem};

use super::GithubActionsEcosystem;
use crate::GitTagsFlavor;
use crate::formatter::GithubActionsFormatter;
use crate::registry::GithubActionsRegistry;
use crate::types::GithubActionsParseResult;
use deps_core::lsp_helpers::DependencyFormatter;

fn sha(c: char) -> String {
    c.to_string().repeat(40)
}

fn parse(uses: &str) -> GithubActionsParseResult {
    let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
    crate::parser::parse_workflow_yaml(&format!("jobs:\n  j:\n    uses: {uses}\n"), &uri).unwrap()
}

async fn ecosystem(server: &mut mockito::ServerGuard, repo: &str) -> GithubActionsEcosystem {
    let _tags = server
        .mock("GET", format!("/repos/{repo}/tags").as_str())
        .match_query(mockito::Matcher::Any)
        .with_body(format!(
            r#"[{{"name": "v2.0.0", "commit": {{"sha": "{}"}}}},
               {{"name": "v1.0.0", "commit": {{"sha": "{}"}}}}]"#,
            sha('b'),
            sha('a')
        ))
        .create_async()
        .await;
    let registry =
        GithubActionsRegistry::for_test(Arc::new(deps_core::HttpCache::new()), server.url(), true);
    let eco = GithubActionsEcosystem::with_registry(Arc::new(registry), GitTagsFlavor::Actions);
    eco.registry.get_versions(repo).await.unwrap();
    eco
}

async fn messages(eco: &GithubActionsEcosystem, parsed: &GithubActionsParseResult) -> Vec<String> {
    let mut out = Vec::new();
    eco.decorate_diagnostics(
        ParsedView::new(parsed),
        DiagnosticSeverities::default(),
        &mut out,
    )
    .await;
    out.iter().map(|d| d.message().to_string()).collect()
}

fn rewrite(formatter: &GithubActionsFormatter, parsed: &GithubActionsParseResult) -> String {
    let dep = &parsed.dependencies[0];
    let current = dep
        .version_requirement()
        .map(deps_core::VersionReq::as_str)
        .unwrap();
    formatter.format_version_replacing_for(
        dep,
        &ConcreteVersion::new("v2.0.0"),
        recognised(formatter, current),
    )
}

#[tokio::test]
async fn slsa_generator_is_never_offered_a_sha_pin() {
    let mut server = mockito::Server::new_async().await;
    let repo = "slsa-framework/slsa-github-generator";
    let eco = ecosystem(&mut server, repo).await;
    let parsed = parse(&format!(
        "{repo}/.github/workflows/generator_generic_slsa3.yml@v1.0.0"
    ));

    assert!(!super::is_sha_pinnable_tag(&parsed.dependencies[0]));
    let messages = messages(&eco, &parsed).await;
    assert_eq!(messages.len(), 1);
    assert!(
        messages[0].contains("requires a release tag ref")
            && messages[0].contains("SHA pinning is not applicable"),
        "{messages:?}"
    );
    assert!(!messages[0].contains("pin to a full"), "{messages:?}");
}

#[tokio::test]
async fn reusable_workflow_without_tag_index_says_manual_edit() {
    let eco = GithubActionsEcosystem::new(Arc::new(deps_core::HttpCache::new()));
    let parsed = parse("o/r/.github/workflows/ci.yml@v1.0.0");

    let messages = messages(&eco, &parsed).await;

    assert!(messages[0].contains("manual edit"), "{messages:?}");
}

#[tokio::test]
async fn reusable_workflow_with_confirmed_tag_has_automated_fix() {
    let mut server = mockito::Server::new_async().await;
    let eco = ecosystem(&mut server, "o/r").await;
    let parsed = parse("o/r/.github/workflows/ci.yml@v1.0.0");

    let messages = messages(&eco, &parsed).await;

    assert!(!messages[0].contains("manual edit"), "{messages:?}");
}

#[tokio::test]
async fn update_is_withheld_only_when_the_called_path_is_gone() {
    let sha_pin = format!("{} # v1.0.0", sha('a'));
    for (status, written, expected) in [
        (404, "v1.0.0", "v1.0.0".to_string()),
        (200, "v1.0.0", "v2.0.0".to_string()),
        (500, "v1.0.0", "v2.0.0".to_string()),
        (404, sha_pin.as_str(), sha_pin.clone()),
        (200, sha_pin.as_str(), format!("{} # v2.0.0", sha('b'))),
    ] {
        let mut server = mockito::Server::new_async().await;
        let eco = ecosystem(&mut server, "o/r").await;
        let contents = server
            .mock("GET", "/repos/o/r/contents/.github/workflows/old.yml")
            .match_query(mockito::Matcher::UrlEncoded("ref".into(), "v2.0.0".into()))
            .with_status(status)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;
        let parsed = parse(&format!("o/r/.github/workflows/old.yml@{written}"));

        eco.probes(ParsedView::new(&parsed), ProbePhase::PostFetch)
            .await;

        contents.assert_async().await;
        assert_eq!(
            eco.formatter
                .target_lacks_called_path(&parsed.dependencies[0], &ConcreteVersion::new("v2.0.0")),
            status == 404,
        );
        assert_eq!(
            rewrite(&eco.formatter, &parsed),
            expected,
            "{status} {written}"
        );
    }
}

/// The planner row `deps-cli update` reports: current and target filled, with its own reason.
#[tokio::test]
async fn missing_called_path_is_reported_with_current_and_target() {
    use deps_core::edit::{ReportOnlyReason, UpdateCandidate, collect_update_candidates};

    let mut server = mockito::Server::new_async().await;
    let eco = ecosystem(&mut server, "o/r").await;
    let _gone = server
        .mock("GET", "/repos/o/r/contents/.github/workflows/old.yml")
        .match_query(mockito::Matcher::Any)
        .with_status(404)
        .create_async()
        .await;
    let content = "jobs:\n  j:\n    uses: o/r/.github/workflows/old.yml@v1.0.0\n";
    let parsed = parse("o/r/.github/workflows/old.yml@v1.0.0");
    eco.probes(ParsedView::new(&parsed), ProbePhase::PostFetch)
        .await;

    let latest = std::collections::HashMap::from([(
        deps_core::NormalizedName::for_test("o/r"),
        deps_core::PackageVersions::latest_only("v2.0.0"),
    )]);
    let resolved = std::collections::HashMap::new();
    let candidates = collect_update_candidates(
        &parsed,
        content,
        deps_core::VersionData::new(&latest, &resolved),
        deps_core::freshness::FreshnessSettings::default(),
        &eco.formatter,
    );

    let [
        UpdateCandidate::ReportOnly {
            reason,
            current,
            target,
            ..
        },
    ] = candidates.as_slice()
    else {
        panic!("expected one report-only row: {candidates:?}");
    };
    assert_eq!(*reason, ReportOnlyReason::CalledPathMissing);
    assert!(format!("{current:?}").contains("v1.0.0"), "{current:?}");
    assert_eq!(target.as_str(), "v2.0.0");
}

/// The LSP republishes open documents only on this event, once per changed repository.
#[tokio::test]
async fn newly_absent_path_announces_probe_evidence_once() {
    let mut server = mockito::Server::new_async().await;
    let eco = ecosystem(&mut server, "o/r").await;
    let _gone = server
        .mock("GET", mockito::Matcher::Regex("/contents/".into()))
        .match_query(mockito::Matcher::Any)
        .with_status(404)
        .create_async()
        .await;
    let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
    let parsed = crate::parser::parse_workflow_yaml(
        "jobs:\n  a:\n    uses: o/r/.github/workflows/a.yml@v1.0.0\n  b:\n    uses: o/r/.github/workflows/b.yml@v1.0.0\n",
        &uri,
    )
    .unwrap();
    let mut events = eco.registry.subscribe_tag_refreshes();

    for _ in 0..2 {
        eco.probes(ParsedView::new(&parsed), ProbePhase::PostFetch)
            .await;
    }

    assert_eq!(
        events.try_recv().unwrap(),
        deps_core::RefreshEvent::ProbeEvidence(deps_core::NormalizedName::for_test("o/r"))
    );
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn subdirectory_action_gone_at_the_latest_release_is_not_rewritten() {
    let mut server = mockito::Server::new_async().await;
    let eco = ecosystem(&mut server, "o/r").await;
    let contents = server
        .mock("GET", "/repos/o/r/contents/init")
        .match_query(mockito::Matcher::UrlEncoded("ref".into(), "v2.0.0".into()))
        .with_status(404)
        .create_async()
        .await;
    let parsed = parse("o/r/init@v1.0.0");

    eco.probes(ParsedView::new(&parsed), ProbePhase::PostFetch)
        .await;

    contents.assert_async().await;
    assert_eq!(rewrite(&eco.formatter, &parsed), "v1.0.0");
}

#[tokio::test]
async fn over_budget_path_probes_are_counted_and_do_not_block_updates() {
    let mut server = mockito::Server::new_async().await;
    let eco = ecosystem(&mut server, "o/r").await;
    let _present = server
        .mock("GET", mockito::Matcher::Regex("/contents/".into()))
        .match_query(mockito::Matcher::Any)
        .with_body("{}")
        .create_async()
        .await;
    let questions: Vec<_> = (0..10_000)
        .map_while(|n| {
            let parsed = parse(&format!("o/r/a{n}@v1.0.0"));
            eco.formatter.latest_path_question(&parsed.dependencies[0])
        })
        .collect();

    let report = eco.registry.run_path_probes(&questions).await;

    assert!(report.skipped_over_budget > 0, "{report:?}");
    assert_eq!(report.issued + report.skipped_over_budget, questions.len());
    let last = parse(&format!("o/r/a{}@v1.0.0", questions.len() - 1));
    assert_eq!(rewrite(&eco.formatter, &last), "v2.0.0");
}

/// The refs one post-fetch pass asks about the called workflow when every ref answers
/// `status`, sorted.
async fn asked_refs(tags: &[&str], uses_ref: &str, status: usize) -> Vec<String> {
    let mut server = mockito::Server::new_async().await;
    let body: Vec<String> = tags
        .iter()
        .zip("123456789".chars())
        .map(|(tag, c)| format!(r#"{{"name": "{tag}", "commit": {{"sha": "{}"}}}}"#, sha(c)))
        .collect();
    let _tags = server
        .mock("GET", "/repos/o/r/tags")
        .match_query(mockito::Matcher::Any)
        .with_body(format!("[{}]", body.join(",")))
        .create_async()
        .await;
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    let _contents = server
        .mock("GET", mockito::Matcher::Regex("/contents/".into()))
        .match_query(mockito::Matcher::Any)
        .with_status(status)
        .with_body_from_request(move |request| {
            let query = request.path_and_query().split_once("ref=").unwrap().1;
            seen.lock().unwrap().push(query.to_string());
            b"{}".to_vec()
        })
        .create_async()
        .await;
    let registry =
        GithubActionsRegistry::for_test(Arc::new(deps_core::HttpCache::new()), server.url(), true);
    let eco = GithubActionsEcosystem::with_registry(Arc::new(registry), GitTagsFlavor::Actions);
    eco.registry.get_versions("o/r").await.unwrap();
    let parsed = parse(&format!("o/r/.github/workflows/old.yml@{uses_ref}"));

    eco.probes(ParsedView::new(&parsed), ProbePhase::PostFetch)
        .await;

    let mut asked = asked.lock().unwrap().clone();
    asked.sort();
    asked
}

#[tokio::test]
async fn older_targets_are_asked_only_after_an_absent_latest() {
    let tags = [
        "v1.0.0",
        "v2.0.0",
        "v3.0.0",
        "v4.0.0",
        "v5.0.0",
        "v6.0.0",
        "v7.0.0",
        "v8.0.0-rc.1",
    ];

    assert_eq!(asked_refs(&tags, "v1.0.0", 200).await, ["v7.0.0"]);
    assert_eq!(
        asked_refs(&tags, "v1.0.0", 404).await,
        ["v3.0.0", "v4.0.0", "v5.0.0", "v6.0.0", "v7.0.0"]
    );
    assert_eq!(asked_refs(&tags, "v5.0.0", 404).await, ["v6.0.0", "v7.0.0"]);
}

#[tokio::test]
async fn prerelease_targets_are_asked_for_a_prerelease_pin() {
    let tags = ["v1.0.0-rc.1", "v2.0.0-rc.1", "v3.0.0"];

    assert_eq!(
        asked_refs(&tags, "v1.0.0-rc.1", 404).await,
        ["v2.0.0-rc.1", "v3.0.0"]
    );
}

#[test]
fn tag_required_repository_matches_case_insensitively() {
    let parsed = parse("SLSA-Framework/SLSA-GitHub-Generator/.github/workflows/g.yml@v1.0.0");

    assert!(parsed.dependencies[0].requires_tag_ref());
}

#[tokio::test]
async fn target_probes_checks_older_osv_fix_target_outside_post_fetch_window() {
    use deps_core::NormalizeName;
    use deps_core::edit::{FixTargetContext, VulnFixSkip, plan_vulnerability_fix};
    use deps_core::lsp_helpers::{ProbeTarget, ProbeTargets};
    use deps_core::osv::{
        Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
    };

    for (status, written, expected_missing) in [
        (404, "v1.0.0".to_string(), true),
        (200, "v1.0.0".to_string(), false),
        (404, format!("{} # v1.0.0", sha('1')), true),
        (200, format!("{} # v1.0.0", sha('1')), false),
    ] {
        let mut server = mockito::Server::new_async().await;
        let tags = [
            ("v1.0.0", sha('1')),
            ("v1.1.0", sha('2')),
            ("v1.2.0", sha('3')),
            ("v1.3.0", sha('4')),
            ("v1.4.0", sha('5')),
            ("v1.5.0", sha('6')),
            ("v1.6.0", sha('7')),
            ("v1.7.0", sha('8')),
            ("v2.0.0", sha('9')),
        ];
        let tags_json = format!(
            "[{}]",
            tags.iter()
                .map(|(name, commit_sha)| format!(
                    r#"{{"name":"{name}","commit":{{"sha":"{commit_sha}"}}}}"#
                ))
                .collect::<Vec<_>>()
                .join(",")
        );
        let _tags = server
            .mock("GET", "/repos/o/r/tags")
            .match_query(mockito::Matcher::Any)
            .with_body(tags_json)
            .create_async()
            .await;
        let fix_probe = server
            .mock("GET", "/repos/o/r/contents/.github/workflows/ci.yml")
            .match_query(mockito::Matcher::UrlEncoded("ref".into(), "v1.1.0".into()))
            .with_status(status)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;
        let _window_probes = server
            .mock("GET", "/repos/o/r/contents/.github/workflows/ci.yml")
            .match_query(mockito::Matcher::Any)
            .with_status(404)
            .with_body("{}")
            .create_async()
            .await;

        let registry = GithubActionsRegistry::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
            true,
        );
        let eco = GithubActionsEcosystem::with_registry(Arc::new(registry), GitTagsFlavor::Actions);
        eco.registry.get_versions("o/r").await.unwrap();
        let parsed = parse(&format!("o/r/.github/workflows/ci.yml@{written}"));

        // Post-fetch window covers only v2.0.0 and the 5 newest tags above v1.0.0 (not v1.1.0).
        eco.probes(ParsedView::new(&parsed), ProbePhase::PostFetch)
            .await;
        assert!(
            !eco.formatter
                .target_lacks_called_path(&parsed.dependencies[0], &ConcreteVersion::new("1.1.0")),
            "post-fetch window must not have probed v1.1.0 yet"
        );

        let mut targets = ProbeTargets::default();
        let dep = &parsed.dependencies[0];
        targets.insert(ProbeTarget {
            package: eco.formatter.normalize_package_name(&dep.name),
            name_range: dep.name_range,
            version: ConcreteVersion::new("1.1.0"),
        });

        let report = eco.target_probes(ParsedView::new(&parsed), &targets).await;
        assert_eq!(report.issued, 1, "status={status} written={written}");
        fix_probe.assert_async().await;
        assert_eq!(
            eco.formatter
                .target_lacks_called_path(dep, &ConcreteVersion::new("1.1.0")),
            expected_missing,
            "status={status} written={written}"
        );

        let advisory = Arc::new(
            Advisory::new(
                "GHSA-2428-0000-0001".to_string(),
                "2025-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .unwrap()
            .with_fixed_versions(vec![OsvVersion::new("1.1.0")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("1.1.0"),
            });
        let planned = plan_vulnerability_fix(
            dep,
            dep.version_range.unwrap(),
            dep.version_requirement()
                .map(deps_core::VersionReq::as_str)
                .unwrap(),
            &dv,
            FixTargetContext::default(),
            &eco.formatter,
        );
        if expected_missing {
            assert_eq!(planned, Err(VulnFixSkip::CalledPathMissing));
        } else {
            assert!(
                planned.is_ok(),
                "expected fix when path exists: {planned:?}"
            );
        }
    }
}
