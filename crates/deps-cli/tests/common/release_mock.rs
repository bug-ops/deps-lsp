//! Mock registries and a mock deps.dev findings service behind the test HTTP mirror, shared by
//! the CLI and LSP release check acceptance tests (tester-owned).
//!
//! Included with `#[path = "../common/release_mock.rs"] mod release_mock;`; a file that uses only a
//! part of it expects `dead_code` on that declaration.

#![expect(clippy::expect_used, reason = "test code")]

use std::sync::{Arc, Mutex};

use mockito::{Matcher, ServerGuard};
use serde_json::{Value, json};

const DAY: i64 = 86_400;

/// One published release: its age in days and whether deps.dev reports an active cooldown.
#[derive(Clone)]
pub(crate) struct Release {
    version: String,
    age_days: i64,
    active: bool,
}

/// A release past every window.
pub(crate) fn settled(version: impl Into<String>, age_days: i64) -> Release {
    Release {
        version: version.into(),
        age_days,
        active: false,
    }
}

/// A release with an active deps.dev cooldown finding.
pub(crate) fn cooling(version: impl Into<String>, age_days: i64) -> Release {
    Release {
        version: version.into(),
        age_days,
        active: true,
    }
}

/// One package as deps.dev knows it.
#[derive(Clone)]
pub(crate) struct Package {
    pub(crate) system: &'static str,
    pub(crate) name: String,
    pub(crate) default: String,
    pub(crate) releases: Vec<Release>,
}

/// What a request for particular versions gets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VersionAnswers {
    Findings,
    ServerError,
}

/// The deps.dev traffic the mock received.
#[derive(Clone, Default)]
pub(crate) struct DepsDevLog {
    bodies: Arc<Mutex<Vec<String>>>,
}

impl DepsDevLog {
    /// The request bodies, in arrival order.
    pub(crate) fn bodies(&self) -> Vec<String> {
        self.bodies.lock().expect("log").clone()
    }

    /// The `(name, version)` pairs of every request that named particular versions.
    pub(crate) fn version_requests(&self) -> Vec<Vec<(String, String)>> {
        self.bodies()
            .iter()
            .filter_map(|body| {
                let body: Value = serde_json::from_str(body).expect("json body");
                let pairs: Vec<(String, String)> = body
                    .get("requests")?
                    .as_array()?
                    .iter()
                    .filter_map(|request| {
                        let key = request.get("versionKey")?;
                        Some((
                            key.get("name")?.as_str()?.to_owned(),
                            key.get("version")?.as_str()?.to_owned(),
                        ))
                    })
                    .collect();
                (!pairs.is_empty()).then_some(pairs)
            })
            .collect()
    }

    /// Every version asked about, across requests.
    pub(crate) fn asked(&self) -> Vec<String> {
        self.version_requests()
            .into_iter()
            .flatten()
            .map(|(_, version)| version)
            .collect()
    }
}

fn now_secs() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("fits")
}

pub(crate) fn rfc3339(epoch: i64) -> String {
    let days = epoch.div_euclid(DAY);
    let rem = epoch.rem_euclid(DAY);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn published(release: &Release) -> String {
    rfc3339(now_secs() - release.age_days * DAY)
}

fn entry(package: &Package, version: &str) -> Value {
    let key = json!({"system": package.system, "name": package.name, "version": version});
    let Some(release) = package.releases.iter().find(|r| r.version == version) else {
        return json!({"versionKey": key});
    };
    let end = rfc3339(now_secs() + if release.active { 5 * DAY } else { -DAY });
    let findings = if release.active {
        json!([{"type": "COOLDOWN", "risk": "RISK_HIGH", "cooldownContext": {"end": end}}])
    } else {
        json!([])
    };
    json!({"versionKey": key, "findings": findings, "cooldownEnd": end})
}

fn answer(packages: &[Package], request: &Value) -> Value {
    let of_version = request.get("versionKey");
    let key = of_version
        .or_else(|| request.get("packageKey"))
        .expect("packageKey or versionKey");
    let name = key.get("name").and_then(Value::as_str).expect("name");
    let Some(package) = packages.iter().find(|p| p.name == name) else {
        return json!({"request": request, "findings": {}});
    };
    let mut findings = json!({"defaultVersion": entry(package, &package.default)});
    let object = findings.as_object_mut().expect("object");
    match of_version {
        Some(key) => {
            let version = key.get("version").and_then(Value::as_str).expect("version");
            object.insert("versionKey".into(), key.clone());
            object.insert("requestedVersion".into(), entry(package, version));
        }
        None => {
            object.insert("packageKey".into(), key.clone());
        }
    }
    json!({"request": request, "findings": findings})
}

fn names_versions(request: &mockito::Request) -> bool {
    request
        .utf8_lossy_body()
        .is_ok_and(|body| body.contains("versionKey"))
}

/// Serves deps.dev findings for `packages` and an OSV service with no advisories.
pub(crate) async fn deps_dev(
    server: &mut ServerGuard,
    packages: Vec<Package>,
    answers: VersionAnswers,
) -> DepsDevLog {
    let log = DepsDevLog::default();
    let path = "/api.deps.dev/v3alpha/findingsbatch";
    let received = log.clone();
    server
        .mock("POST", path)
        .match_request(move |request| {
            answers == VersionAnswers::Findings || !names_versions(request)
        })
        .with_body_from_request(move |request| {
            let text = request.utf8_lossy_body().expect("body").into_owned();
            let body: Value = serde_json::from_str(&text).expect("json");
            let responses: Vec<Value> = body
                .get("requests")
                .and_then(Value::as_array)
                .expect("requests")
                .iter()
                .map(|request| answer(&packages, request))
                .collect();
            received.bodies.lock().expect("log").push(text);
            json!({"responses": responses, "nextPageToken": ""})
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    if answers == VersionAnswers::ServerError {
        let received = log.clone();
        server
            .mock("POST", path)
            .match_request(names_versions)
            .with_status(500)
            .with_body_from_request(move |request| {
                let text = request.utf8_lossy_body().expect("body").into_owned();
                received.bodies.lock().expect("log").push(text);
                Vec::new()
            })
            .expect_at_least(0)
            .create_async()
            .await;
    }
    server
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(|request| {
            let body: Value = serde_json::from_slice(request.body().expect("body")).expect("batch");
            let queries = body
                .get("queries")
                .and_then(Value::as_array)
                .expect("queries");
            json!({"results": vec![json!({}); queries.len()]})
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    log
}

async fn get(server: &mut ServerGuard, path: &str, body: String) {
    server
        .mock("GET", path)
        .match_query(Matcher::Any)
        .with_body(body)
        .expect_at_least(0)
        .create_async()
        .await;
}

/// Serves the npm packument of `name`; the last release is `dist-tags.latest`.
pub(crate) async fn npm(server: &mut ServerGuard, name: &str, releases: &[Release]) -> Package {
    let latest = releases.last().expect("a release").version.clone();
    let versions: serde_json::Map<String, Value> = releases
        .iter()
        .map(|r| (r.version.clone(), json!({})))
        .collect();
    let time: serde_json::Map<String, Value> = releases
        .iter()
        .map(|r| (r.version.clone(), Value::String(published(r))))
        .collect();
    get(
        server,
        &format!("/registry.npmjs.org/{name}"),
        json!({"name": name, "dist-tags": {"latest": latest}, "versions": versions, "time": time})
            .to_string(),
    )
    .await;
    Package {
        system: "NPM",
        name: name.to_owned(),
        default: latest,
        releases: releases.to_vec(),
    }
}

/// Serves `maven-metadata.xml` and the directory listing of `com.example:{artifact}`;
/// `release` is the metadata's release and deps.dev's default version.
pub(crate) async fn maven(
    server: &mut ServerGuard,
    artifact: &str,
    releases: &[Release],
    release: &str,
) -> Package {
    let base = format!("/repo1.maven.org/maven2/com/example/{artifact}");
    let versions = releases.iter().fold(String::new(), |all, r| {
        all + "<version>" + &r.version + "</version>"
    });
    get(
        server,
        &format!("{base}/maven-metadata.xml"),
        format!(
            "<metadata><versioning><latest>{release}</latest><release>{release}</release>\
             <versions>{versions}</versions></versioning></metadata>"
        ),
    )
    .await;
    let rows = releases.iter().fold(String::new(), |all, r| {
        let at: String = published(r).replace('T', " ").chars().take(16).collect();
        let v = &r.version;
        all + &format!("<a href=\"{v}/\" title=\"{v}/\">{v}/</a>        {at}         -\n")
    });
    get(
        server,
        &format!("{base}/"),
        format!("<html><body><pre>\n{rows}</pre></body></html>"),
    )
    .await;
    Package {
        system: "MAVEN",
        name: format!("com.example:{artifact}"),
        default: release.to_owned(),
        releases: releases.to_vec(),
    }
}

/// Two builds of `com.example:widget`: 31.1 and 33.7.2 are settled, 33.8.0 has `newest`.
pub(crate) async fn two_builds(server: &mut ServerGuard, newest: fn(&str) -> Release) -> Package {
    let releases = [
        settled("31.1-jre", 900),
        settled("31.1-android", 900),
        settled("33.7.2-jre", 60),
        settled("33.7.2-android", 60),
        newest("33.8.0-jre"),
        newest("33.8.0-android"),
    ];
    maven(server, "widget", &releases, "33.8.0-jre").await
}

/// A `pom.xml` declaring `com.example:widget` once per version.
pub(crate) fn pom(versions: &[&str]) -> String {
    let dependencies = versions.iter().fold(String::new(), |all, version| {
        all + "    <dependency><groupId>com.example</groupId><artifactId>widget</artifactId><version>"
            + version
            + "</version></dependency>\n"
    });
    format!(
        "<project>\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>g</groupId>\n  \
         <artifactId>p</artifactId>\n  <version>1</version>\n  <dependencies>\n{dependencies}  \
         </dependencies>\n</project>\n"
    )
}
