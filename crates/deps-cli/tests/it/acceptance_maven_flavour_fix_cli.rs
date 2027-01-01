//! Acceptance tests (tester-owned) for #2664: a security fix keeps the `-jre` flavour when the
//! registry's latest is the `-android` build.

#![cfg(all(feature = "test-util", feature = "maven"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, metadata, serve};

const ADVISORY: &str = "GHSA-2664-2664-2664";

#[tokio::test]
async fn test_update_security_fix_keeps_the_jre_flavour_under_an_android_latest() {
    let mut server = mockito::Server::new_async().await;
    let _metadata = serve(
        &mut server,
        "/repo1.maven.org/maven2/com/example/widget/maven-metadata.xml",
        &metadata(
            &["31.0-jre", "33.0.0-jre", "33.0.0-android"],
            "33.0.0-android",
        ),
    )
    .await;
    let _batch = server
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(|request| {
            let vulnerable = request
                .utf8_lossy_body()
                .is_ok_and(|body| body.contains("31.0-jre"));
            let vulns = if vulnerable {
                format!(r#"{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z"}}"#)
            } else {
                String::new()
            };
            format!(r#"{{"results":[{{"vulns":[{vulns}]}}]}}"#).into_bytes()
        })
        .create_async()
        .await;
    let _record = serve(
        &mut server,
        &format!("/api.osv.dev/v1/vulns/{ADVISORY}"),
        &format!(
            r#"{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z","summary":"s","affected":[{{"package":{{"name":"com.example:widget","ecosystem":"Maven"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"33.0.0-android"}}]}}]}}]}}"#
        ),
    )
    .await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/pom.xml",
        "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>p</artifactId>\
         <version>1</version><dependencies><dependency><groupId>com.example</groupId>\
         <artifactId>widget</artifactId><version>31.0-jre</version></dependency></dependencies></project>\n",
    );

    let run = sandbox
        .update(&server.url(), "pom.xml", &["--security-only"])
        .await;

    let after = sandbox.read("project/pom.xml");
    assert!(
        after.contains("<version>33.0.0-jre</version>"),
        "{after}\n{}",
        run.all()
    );
}
