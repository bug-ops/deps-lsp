//! Acceptance test (tester-owned) for #2587: an advisory stub with an invalid id is a data
//! defect with a reason of its own, not a failed query.

#![cfg(feature = "test-util")]

use std::sync::Arc;
use std::time::Duration;

use deps_core::osv::{OsvClient, OsvPackageName, OsvQueryName, OsvVersion, ScanTarget};
use deps_core::test_util::vuln_key;
use deps_core::{ConcreteVersion, EcosystemId, HttpCache};

#[tokio::test]
async fn scan_invalid_advisory_id_is_an_invalid_record_not_a_failed_query() {
    let mut server = mockito::Server::new_async().await;
    let _batch = server
        .mock("POST", "/v1/querybatch")
        .with_body(r#"{"results":[{"vulns":[{"id":"a/b","modified":""}]}]}"#)
        .create_async()
        .await;
    let client = OsvClient::for_test(Arc::new(HttpCache::new()), server.url());
    let target = ScanTarget::new(
        vuln_key("actions/checkout"),
        OsvQueryName::Confirmed(OsvPackageName::new("actions/checkout").expect("name")),
        OsvVersion::new("4.0.0"),
        ConcreteVersion::new("v4.0.0"),
    );

    let outcomes = client
        .scan(
            EcosystemId::GithubActions,
            &[target],
            Duration::from_secs(30),
        )
        .await;

    let outcome = format!("{:?}", outcomes.get(&vuln_key("actions/checkout")));
    assert!(outcome.contains("InvalidAdvisoryRecord"), "{outcome}");
}
