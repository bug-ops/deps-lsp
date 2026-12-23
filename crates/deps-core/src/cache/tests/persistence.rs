//! `HttpCache` persists and restores through the disk tier (spec 051, loopback admitted).

use super::super::persist::PersistKey;
use super::*;
use crate::net_policy::MapEnv;
use crate::policy_config::{CachePersistence, WorkspaceRegistriesSetting};
use mockito::{Matcher, Server, ServerGuard};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;

const DEADLINE: Duration = Duration::from_secs(5);
const BODY: &str = "registry body";

struct Disk {
    home: TempDir,
    target: PersistenceTarget,
}

fn disk() -> Disk {
    let home = tempfile::tempdir().expect("temp home");
    std::fs::create_dir_all(home.path().join("Library").join("Caches")).expect("mac cache root");
    let path = home.path().display().to_string();
    let env = MapEnv::new()
        .with_var("HOME", &path)
        .with_var("LOCALAPPDATA", &path);
    let target = PersistenceTarget::from_config(CachePersistence::Disk, &env);
    Disk { home, target }
}

impl Disk {
    /// A cache as a freshly started process would build it.
    fn process(&self) -> HttpCache {
        let cache = HttpCache::new();
        cache.set_persistence(self.target.clone());
        cache
    }

    fn entries(&self) -> Vec<PathBuf> {
        fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
            for child in std::fs::read_dir(dir).expect("read dir") {
                let path = child.expect("dir entry").path();
                if path.is_dir() {
                    walk(&path, found);
                } else if path.extension().is_some_and(|ext| ext == "entry") {
                    found.push(path);
                }
            }
        }
        let mut found = Vec::new();
        walk(self.home.path(), &mut found);
        found
    }

    fn age_all(&self, age: Duration) {
        self.stamp_all(SystemTime::now() - age);
    }

    fn stamp_all(&self, at: SystemTime) {
        for path in self.entries() {
            crate::fs_probe::open_for_restamp(&path)
                .expect("open")
                .set_modified(at)
                .expect("stamp");
        }
    }
}

async fn flush(cache: &HttpCache) {
    assert_eq!(
        cache.flush_persistence(DEADLINE).await,
        FlushOutcome::Drained
    );
}

/// Fetches `url` in a first process and returns once it is on disk.
async fn seed(disk: &Disk, url: &str) {
    let cache = disk.process();
    cache.get_cached(url).await.expect("first fetch");
    flush(&cache).await;
}

async fn registry() -> ServerGuard {
    Server::new_async().await
}

async fn ok_mock(server: &mut ServerGuard, path: &str, hits: usize) -> mockito::Mock {
    server
        .mock("GET", path)
        .match_header("if-none-match", Matcher::Missing)
        .with_header("etag", "\"v1\"")
        .with_body(BODY)
        .expect(hits)
        .create_async()
        .await
}

#[tokio::test]
async fn restart_inside_the_window_sends_no_request() {
    let (disk, mut server) = (disk(), registry().await);
    let mock = ok_mock(&mut server, "/pkg", 1).await;
    let url = format!("{}/pkg", server.url());
    seed(&disk, &url).await;

    let body = disk.process().get_cached(&url).await.expect("restored");

    assert_eq!(body.as_ref(), BODY.as_bytes());
    mock.assert_async().await;
}

#[tokio::test]
async fn first_wave_after_a_restart_is_served_from_disk() {
    let (disk, mut server) = (disk(), registry().await);
    let mock = ok_mock(&mut server, "/pkg", 1).await;
    let url = format!("{}/pkg", server.url());
    seed(&disk, &url).await;
    let cache = disk.process();

    let bodies = futures::future::join_all((0..8).map(|_| cache.get_cached(&url))).await;

    assert!(bodies.into_iter().all(|body| body.is_ok()));
    mock.assert_async().await;
}

#[tokio::test]
async fn restart_after_the_window_revalidates_once_and_restamps() {
    let (disk, mut server) = (disk(), registry().await);
    let _first = ok_mock(&mut server, "/pkg", 1).await;
    let url = format!("{}/pkg", server.url());
    seed(&disk, &url).await;
    disk.age_all(Duration::from_mins(11));
    let revalidation = server
        .mock("GET", "/pkg")
        .match_header("if-none-match", "\"v1\"")
        .with_status(304)
        .expect(1)
        .create_async()
        .await;
    let cache = disk.process();

    let body = cache.get_cached(&url).await.expect("revalidated");
    flush(&cache).await;

    assert_eq!(body.as_ref(), BODY.as_bytes());
    revalidation.assert_async().await;
    let stamped = std::fs::metadata(&disk.entries()[0])
        .and_then(|meta| meta.modified())
        .expect("mtime");
    let age = SystemTime::now()
        .duration_since(stamped)
        .unwrap_or_default();
    assert!(age < Duration::from_mins(1), "{age:?}");
}

#[tokio::test]
async fn restart_after_a_304_reports_the_time_of_that_confirmation() {
    let (disk, mut server) = (disk(), registry().await);
    let _first = ok_mock(&mut server, "/pkg", 1).await;
    let url = format!("{}/pkg", server.url());
    let origin = TrustedPrefix::parse(&server.url()).expect("origin");
    let read = async |cache: &HttpCache| {
        let dated = cache
            .get_cached_trusted_origin_dated(&url, &origin, None, BodyLimit::DEFAULT)
            .await
            .expect("read");
        flush(cache).await;
        SystemTime::now()
            .duration_since(dated.retrieved_at)
            .unwrap_or_default()
    };
    read(&disk.process()).await;
    disk.age_all(Duration::from_hours(48));
    let revalidation = server
        .mock("GET", "/pkg")
        .match_header("if-none-match", "\"v1\"")
        .with_status(304)
        .expect(1)
        .create_async()
        .await;
    read(&disk.process()).await;

    let restarted = disk.process();
    restarted.set_offline(NetworkMode::Offline);
    let age = read(&restarted).await;

    revalidation.assert_async().await;
    assert!(age < Duration::from_mins(1), "{age:?}");
}

/// A `304` validates the body held in memory, so a file with another body is rewritten.
#[tokio::test]
async fn not_modified_rewrites_an_entry_whose_stored_body_differs() {
    let (disk, mut server) = (disk(), registry().await);
    let _first = ok_mock(&mut server, "/pkg", 1).await;
    let url = format!("{}/pkg", server.url());
    let cache = disk.process();
    cache.get_cached(&url).await.expect("first fetch");
    flush(&cache).await;
    let path = disk.entries().remove(0);
    let mut bytes = std::fs::read(&path).expect("entry bytes");
    *bytes.last_mut().expect("body") ^= 1;
    std::fs::write(&path, bytes).expect("change the entry");
    let revalidation = server
        .mock("GET", "/pkg")
        .match_header("if-none-match", "\"v1\"")
        .with_status(304)
        .expect(1)
        .create_async()
        .await;

    cache.get_cached(&url).await.expect("revalidated");
    flush(&cache).await;
    let restored = disk.process();
    restored.set_offline(NetworkMode::Offline);
    let body = restored.get_cached(&url).await.expect("restored");

    assert_eq!(body.as_ref(), BODY.as_bytes());
    revalidation.assert_async().await;
}

#[tokio::test]
async fn offline_restart_serves_a_stale_entry_without_a_request() {
    let (disk, mut server) = (disk(), registry().await);
    let mock = ok_mock(&mut server, "/pkg", 1).await;
    let url = format!("{}/pkg", server.url());
    seed(&disk, &url).await;
    disk.age_all(Duration::from_hours(2));
    let cache = disk.process();
    cache.set_offline(NetworkMode::Offline);

    let body = cache.get_cached(&url).await.expect("restored offline");

    assert_eq!(body.as_ref(), BODY.as_bytes());
    mock.assert_async().await;
}

#[tokio::test]
async fn another_accept_value_is_a_miss() {
    let (disk, mut server) = (disk(), registry().await);
    let mock = ok_mock(&mut server, "/pkg", 2).await;
    let url = format!("{}/pkg", server.url());
    seed(&disk, &url).await;

    disk.process()
        .get_cached_with_headers(&url, &[RequestHeader::Accept("application/xml")])
        .await
        .expect("fetched");

    mock.assert_async().await;
}

#[tokio::test]
async fn expired_and_future_entries_are_deleted_and_refetched() {
    let day = Duration::from_hours(24);
    for stamp in [SystemTime::now() - day * 8, SystemTime::now() + day] {
        let (disk, mut server) = (disk(), registry().await);
        let mock = ok_mock(&mut server, "/pkg", 2).await;
        let url = format!("{}/pkg", server.url());
        seed(&disk, &url).await;
        disk.stamp_all(stamp);
        let cache = disk.process();
        cache.set_offline(NetworkMode::Offline);

        assert!(cache.get_cached(&url).await.is_err(), "{stamp:?}");
        flush(&cache).await;
        assert!(disk.entries().is_empty(), "{stamp:?}");

        cache.set_offline(NetworkMode::Online);
        cache.get_cached(&url).await.expect("refetched");
        mock.assert_async().await;
    }
}

#[tokio::test]
async fn credentialed_workspace_post_and_disabled_requests_never_reach_disk() {
    let (disk, mut server) = (disk(), registry().await);
    let _get = server
        .mock("GET", "/pkg")
        .with_body(BODY)
        .create_async()
        .await;
    let _post = server
        .mock("POST", "/pkg")
        .with_body(BODY)
        .create_async()
        .await;
    let url = format!("{}/pkg", server.url());
    let cache = disk.process();
    cache.set_registry_policy(WorkspaceRegistriesSetting::All.to_policy());
    let local = prefix(&format!("{}/", server.url()));
    let token = bearer("secret");

    cache
        .get_cached_trusted_origin(&url, &local, credential(&token, &local), None)
        .await
        .expect("credentialed");
    cache.get_cached_workspace(&url).await.expect("workspace");
    cache.post_json(&url, &"query").await.expect("post");
    cache.set_cache_enabled(CacheMode::Disabled);
    cache.get_cached(&url).await.expect("disabled");
    flush(&cache).await;

    assert!(disk.entries().is_empty());
}

#[tokio::test]
async fn in_memory_hits_never_touch_the_disk() {
    let (disk, mut server) = (disk(), registry().await);
    let _mock = ok_mock(&mut server, "/pkg", 1).await;
    let url = format!("{}/pkg", server.url());
    seed(&disk, &url).await;
    let cache = disk.process();
    cache.get_cached(&url).await.expect("restored");
    flush(&cache).await;
    let tier = cache.disk_tier().expect("disk target");
    let before = tier.seams().accesses.load(Ordering::SeqCst);

    for _ in 0..5 {
        cache.get_cached(&url).await.expect("memory hit");
    }

    assert_eq!(tier.seams().accesses.load(Ordering::SeqCst), before);
}

#[tokio::test]
async fn memory_target_stops_disk_use_and_keeps_the_files() {
    let (disk, mut server) = (disk(), registry().await);
    let mock = ok_mock(&mut server, "/pkg", 2).await;
    let url = format!("{}/pkg", server.url());
    seed(&disk, &url).await;
    let cache = disk.process();

    cache.set_persistence(PersistenceTarget::Memory);
    cache.get_cached(&url).await.expect("fetched");

    mock.assert_async().await;
    assert_eq!(disk.entries().len(), 1);
}

#[tokio::test]
async fn oversize_response_removes_the_older_disk_copy() {
    let (disk, mut server) = (disk(), registry().await);
    let _small = ok_mock(&mut server, "/pkg", 1).await;
    let url = format!("{}/pkg", server.url());
    seed(&disk, &url).await;
    disk.age_all(Duration::from_mins(11));
    let _large = server
        .mock("GET", "/pkg")
        .match_header("if-none-match", "\"v1\"")
        .with_body(vec![b'x'; MAX_CACHEABLE_ENTRY_BYTES + 1])
        .create_async()
        .await;
    let cache = disk.process();

    let body = cache.get_cached(&url).await.expect("refreshed");
    flush(&cache).await;

    assert_eq!(body.len(), MAX_CACHEABLE_ENTRY_BYTES + 1);
    assert!(disk.entries().is_empty());
}

struct Listing {
    server: ServerGuard,
    prefix: TrustedPrefix,
}

impl Listing {
    async fn new() -> Self {
        let server = registry().await;
        let prefix = prefix(&format!("{}/", server.url()));
        Self { server, prefix }
    }

    async fn fetch(&self, cache: &HttpCache, page: u32, role: PageRole) -> Bytes {
        let url = format!("{}/tags?page={page}", self.server.url());
        cache
            .get_cached_trusted_origin_paged(
                &url,
                &self.prefix,
                RequestAuth::ANONYMOUS,
                RevalidationFailure::ServeStale,
                BodyLimit::DEFAULT,
                role,
            )
            .await
            .expect("page")
            .body
    }

    async fn page(&mut self, page: u32, body: &str) -> mockito::Mock {
        self.server
            .mock("GET", format!("/tags?page={page}").as_str())
            .with_header("etag", &format!("\"{body}\""))
            .with_body(body)
            .expect(1)
            .create_async()
            .await
    }
}

/// A fresh page 1 must not be combined with an older page 2 without validating it (FR-013).
#[tokio::test]
async fn older_second_page_is_revalidated_against_a_newer_first_page() {
    let disk = disk();
    let mut listing = Listing::new().await;
    let first = listing.page(1, "one").await;
    let second = listing.page(2, "two").await;
    let seeding = disk.process();
    listing.fetch(&seeding, 2, PageRole::ListingPage).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    listing.fetch(&seeding, 1, PageRole::ListingPage).await;
    flush(&seeding).await;
    first.assert_async().await;
    second.assert_async().await;
    second.remove_async().await;
    let revalidation = listing
        .server
        .mock("GET", "/tags?page=2")
        .match_header("if-none-match", "\"two\"")
        .with_status(304)
        .expect(1)
        .create_async()
        .await;
    let cache = disk.process();

    listing.fetch(&cache, 1, PageRole::ListingPage).await;
    let body = listing.fetch(&cache, 2, PageRole::ListingPage).await;

    assert_eq!(body.as_ref(), b"two");
    revalidation.assert_async().await;
}

#[tokio::test]
async fn newer_second_page_is_served_with_a_fresh_first_page() {
    let disk = disk();
    let mut listing = Listing::new().await;
    let first = listing.page(1, "one").await;
    let second = listing.page(2, "two").await;
    let seeding = disk.process();
    listing.fetch(&seeding, 1, PageRole::ListingPage).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    listing.fetch(&seeding, 2, PageRole::ListingPage).await;
    flush(&seeding).await;
    let cache = disk.process();

    listing.fetch(&cache, 1, PageRole::ListingPage).await;
    let body = listing.fetch(&cache, 2, PageRole::ListingPage).await;

    assert_eq!(body.as_ref(), b"two");
    first.assert_async().await;
    second.assert_async().await;
}

/// The GitHub client declares its tag pages as a listing and its compare probe as standalone:
/// an older page 2 is revalidated against a newer page 1, the probe is not.
#[tokio::test]
async fn github_client_declares_page_roles() {
    use crate::github::{CompareBase, GithubTagsClient};
    use crate::lsp_helpers::CommitSha;

    let (disk, mut server) = (disk(), registry().await);
    let head = CommitSha::parse(&"a".repeat(40)).expect("sha");
    let page_one = "/repos/o/r/tags?per_page=100&page=1";
    let page_two = "/repos/o/r/tags?per_page=100&page=2";
    let compare = format!("/repos/o/r/compare/HEAD...{head}?per_page=1&page=2");
    let mut seeded = Vec::new();
    for path in [page_one, page_two, compare.as_str()] {
        seeded.push(ok_mock(&mut server, path, 1).await);
    }
    let client =
        |cache: HttpCache| GithubTagsClient::for_test(Arc::new(cache), server.url(), false);
    let seeding = client(disk.process());
    seeding.fetch_tags_page("o/r", 2).await.expect("page 2");
    tokio::time::sleep(Duration::from_millis(50)).await;
    seeding.fetch_tags_page("o/r", 1).await.expect("page 1");
    seeding
        .fetch_compare("o/r", CompareBase::DefaultBranchHead, &head)
        .await
        .expect("compare");
    flush(seeding.cache()).await;
    assert_eq!(disk.entries().len(), 3, "every declared page is persisted");
    let restarted = client(disk.process());
    let revalidation = server
        .mock("GET", page_two)
        .match_header("if-none-match", "\"v1\"")
        .with_status(304)
        .expect(1)
        .create_async()
        .await;

    restarted.fetch_tags_page("o/r", 1).await.expect("page 1");
    restarted.fetch_tags_page("o/r", 2).await.expect("page 2");
    restarted
        .fetch_compare("o/r", CompareBase::DefaultBranchHead, &head)
        .await
        .expect("compare");

    revalidation.assert_async().await;
    for mock in seeded {
        mock.assert_async().await;
    }
}

#[tokio::test]
async fn standalone_probe_is_served_from_its_own_age() {
    let disk = disk();
    let mut listing = Listing::new().await;
    let probe = listing.page(2, "compare").await;
    let seeding = disk.process();
    listing.fetch(&seeding, 2, PageRole::Standalone).await;
    flush(&seeding).await;

    listing
        .fetch(&disk.process(), 2, PageRole::Standalone)
        .await;

    probe.assert_async().await;
}

#[test]
fn page_url_without_a_role_is_not_persisted() {
    assert!(
        PersistKey::new(
            "https://api.github.com/repos/a/b/tags?page=1",
            CacheTier::Baseline,
            KeyAuth::Anonymous(None),
            "",
            None,
        )
        .is_none()
    );
}
