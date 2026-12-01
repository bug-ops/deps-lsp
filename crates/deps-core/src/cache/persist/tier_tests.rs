//! `FileStore` compare-and-swap rules and `DiskTier` state transitions.

#[cfg(feature = "test-util")]
use super::FlushOutcome;
use super::PersistenceTarget;
use super::dir::CacheDir;
use super::file_store::{FileStore, StoreSeams, WriteResult};
use super::format::{PendingEntry, PersistedEntry, StoredHeaders};
use super::freshness::ValidatedAt;
use super::key::PersistKey;
use super::tier::{DiskOp, DiskTier, QUEUE_OPS, TierState, WriteFailure};
use crate::cache::CacheTier;
use crate::cache::auth::KeyAuth;
use crate::net_policy::MapEnv;
use crate::policy_config::CachePersistence;
use std::assert_matches;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;

const DEADLINE: Duration = Duration::from_secs(5);

struct Root {
    home: TempDir,
    dir: CacheDir,
}

fn root() -> Root {
    let home = tempfile::tempdir().expect("temp home");
    std::fs::create_dir_all(home.path().join("Library").join("Caches")).expect("mac cache root");
    let path = home.path().display().to_string();
    let env = MapEnv::new()
        .with_var("HOME", &path)
        .with_var("LOCALAPPDATA", &path);
    let PersistenceTarget::Disk(dir) = PersistenceTarget::from_config(CachePersistence::Disk, &env)
    else {
        panic!("a temporary home resolves to a disk target");
    };
    Root { home, dir }
}

fn key(url: &str) -> PersistKey {
    PersistKey::new(url, CacheTier::Baseline, KeyAuth::Anonymous(None), "", None)
        .expect("eligible url")
}

fn serde_key() -> PersistKey {
    key("https://index.crates.io/se/rd/serde")
}

fn entry(key: &PersistKey, etag: &str, body: &str) -> PersistedEntry {
    pending(key, etag, body).seal()
}

fn pending(key: &PersistKey, etag: &str, body: &str) -> PendingEntry {
    let headers = StoredHeaders {
        etag: Some(etag),
        ..StoredHeaders::default()
    };
    PendingEntry::new(key, headers, body.as_bytes().to_vec().into()).expect("within caps")
}

fn at(seconds_ago: u64) -> ValidatedAt {
    ValidatedAt::new(SystemTime::now() - Duration::from_secs(seconds_ago))
}

fn store(root: &Root) -> FileStore {
    FileStore::open(&root.dir, Arc::default()).expect("store opens")
}

fn body_of(store: &FileStore, key: &PersistKey) -> Option<String> {
    store
        .get(key)
        .map(|(entry, _)| String::from_utf8_lossy(entry.body()).into_owned())
}

fn entry_file(root: &Root, key: &PersistKey) -> PathBuf {
    find(root.home.path(), &key.file_name()).expect("entry file")
}

fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .find_map(|child| {
            let path = child.path();
            if path.is_dir() {
                find(&path, name)
            } else {
                (child.file_name() == name).then_some(path)
            }
        })
}

#[test]
fn later_validation_is_never_overwritten() {
    let root = root();
    let store = store(&root);
    let key = serde_key();
    store
        .put_if_newer(&key, &entry(&key, "v2", "new"), at(10))
        .expect("write");

    let older = store
        .put_if_newer(&key, &entry(&key, "v1", "old"), at(100))
        .expect("write");
    let restamp = store
        .restamp_if_matches(&key, &entry(&key, "v1", "old"), at(100))
        .expect("restamp");

    assert_eq!(older, WriteResult::Skipped);
    assert_eq!(restamp, WriteResult::Skipped);
    assert_eq!(body_of(&store, &key).as_deref(), Some("new"));
}

/// A `Put` dropped on the way leaves `v1` on disk; the `304` for `v2` must not bless it.
#[test]
fn restamp_of_another_body_writes_the_full_entry() {
    let root = root();
    let store = store(&root);
    let key = serde_key();
    store
        .put_if_newer(&key, &entry(&key, "v1", "old"), at(100))
        .expect("write");

    let result = store
        .restamp_if_matches(&key, &entry(&key, "v2", "new"), at(10))
        .expect("restamp");

    assert_eq!(result, WriteResult::Written);
    assert_eq!(body_of(&store, &key).as_deref(), Some("new"));
}

#[test]
fn restamp_of_a_changed_body_writes_the_full_entry() {
    for change in [
        (|bytes: &mut Vec<u8>| *bytes.last_mut().expect("body") ^= 1) as fn(&mut Vec<u8>),
        |bytes| bytes.truncate(bytes.len() - 1),
        |bytes| bytes.push(b'x'),
    ] {
        let root = root();
        let store = store(&root);
        let key = serde_key();
        let same = entry(&key, "v1", "body");
        store.put_if_newer(&key, &same, at(1000)).expect("write");
        let path = entry_file(&root, &key);
        let mut bytes = std::fs::read(&path).expect("entry bytes");
        let written = bytes.clone();
        change(&mut bytes);
        std::fs::write(&path, &bytes).expect("change the entry");

        let result = store
            .restamp_if_matches(&key, &same, at(0))
            .expect("restamp");

        assert_eq!(result, WriteResult::Written);
        assert_eq!(std::fs::read(&path).expect("entry bytes"), written);
    }
}

#[test]
fn restamp_of_the_same_entry_only_advances_the_stamp() {
    let root = root();
    let store = store(&root);
    let key = serde_key();
    let same = entry(&key, "v1", "body");
    store.put_if_newer(&key, &same, at(1000)).expect("write");
    let stamp = at(10);

    let result = store
        .restamp_if_matches(&key, &same, stamp)
        .expect("restamp");

    assert_eq!(result, WriteResult::Restamped);
    let (_, validated_at) = store.get(&key).expect("stored");
    let drift = stamp
        .time()
        .duration_since(validated_at.time())
        .unwrap_or_default();
    assert!(drift < Duration::from_secs(2), "{drift:?}");
}

#[test]
fn normalized_url_variants_share_one_entry() {
    let root = root();
    let store = store(&root);
    let written = key("https://API.GitHub.com:443/repos/a/b/releases?per_page=100");
    store
        .put_if_newer(&written, &entry(&written, "v", "body"), at(1))
        .expect("write");

    let read = key("https://api.github.com/repos/a/b/releases?per_page=100");

    assert_eq!(written.url(), read.url());
    assert_eq!(body_of(&store, &read).as_deref(), Some("body"));
}

#[cfg(feature = "test-util")]
#[test]
fn corrupt_entry_is_deleted_and_logged_without_its_content() {
    let root = root();
    let store = store(&root);
    let key = serde_key();
    store
        .put_if_newer(&key, &entry(&key, "v", "body"), at(1))
        .expect("write");
    let path = entry_file(&root, &key);
    let header = br#"{"url":"ghp_SecretShapedMarker"}"#;
    let mut corrupt = b"DEPSLSPC\x01\x00".to_vec();
    corrupt.extend_from_slice(&u32::try_from(header.len()).expect("short").to_le_bytes());
    corrupt.extend_from_slice(header);
    std::fs::write(&path, corrupt).expect("corrupt the entry");

    let output = crate::test_util::capture_tracing_output_at(tracing::Level::DEBUG, || {
        assert!(store.get(&key).is_none());
    });

    assert!(output.contains("Header"), "{output}");
    assert!(!output.contains("SecretShapedMarker"), "{output}");
    assert!(!path.exists(), "a corrupt entry is deleted");
}

/// A planted FIFO or symlink never blocks, is never read, and is replaced by the next write.
#[cfg(unix)]
#[test]
fn planted_fifo_or_symlink_is_replaced_by_a_private_regular_file() {
    use std::os::unix::fs::PermissionsExt;

    for symlink in [false, true] {
        let root = root();
        let store = store(&root);
        let key = serde_key();
        let one = entry(&key, "v", "body");
        store.put_if_newer(&key, &one, at(1)).expect("write");
        let path = entry_file(&root, &key);
        std::fs::remove_file(&path).expect("remove");
        let target = root.home.path().join("target");
        std::fs::write(&target, "untouched").expect("target");
        if symlink {
            std::os::unix::fs::symlink(&target, &path).expect("symlink");
        } else {
            let made = std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .expect("mkfifo runs");
            assert!(made.success());
        }

        assert!(store.get(&key).is_none());
        let restamp = store
            .restamp_if_matches(&key, &one, at(0))
            .expect("restamp");
        assert_eq!(restamp, WriteResult::Skipped, "symlink={symlink}");
        let put = store.put_if_newer(&key, &one, at(0)).expect("put");

        assert_eq!(put, WriteResult::Written, "symlink={symlink}");
        let meta = std::fs::symlink_metadata(&path).expect("entry");
        assert!(meta.file_type().is_file(), "symlink={symlink}");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::read_to_string(&target).expect("target"),
            "untouched"
        );
        assert_eq!(body_of(&store, &key).as_deref(), Some("body"));
    }
}

#[cfg(windows)]
#[test]
fn rename_over_a_file_held_open_succeeds() {
    let root = root();
    let store = store(&root);
    let key = serde_key();
    store
        .put_if_newer(&key, &entry(&key, "v1", "old"), at(100))
        .expect("write");
    let held = std::fs::File::open(entry_file(&root, &key)).expect("hold");

    let result = store
        .put_if_newer(&key, &entry(&key, "v2", "new"), at(1))
        .expect("write over a held file");

    assert_eq!(result, WriteResult::Written);
    drop(held);
}

const ROLE_ENV: &str = "DEPS_CORE_PERSIST_ROLE_HOME";
const ROUNDS: usize = 200;

/// Hammers one key through every compare-and-swap method; every read must be a whole body.
fn hammer(home: &str) {
    let env = MapEnv::new()
        .with_var("HOME", home)
        .with_var("LOCALAPPDATA", home);
    let PersistenceTarget::Disk(dir) = PersistenceTarget::from_config(CachePersistence::Disk, &env)
    else {
        panic!("disk target");
    };
    let store = FileStore::open(&dir, Arc::default()).expect("store opens");
    let key = serde_key();
    let bodies = ["a".repeat(64 * 1024), "b".repeat(32 * 1024)];
    let entries = [entry(&key, "a", &bodies[0]), entry(&key, "b", &bodies[1])];
    for (round, one) in (0..ROUNDS).zip(entries.iter().cycle()) {
        // Windows may refuse a rename while the other process holds the file.
        let written = match round % 3 {
            0 => store.put_if_newer(&key, one, at(0)).map(drop),
            1 => store.restamp_if_matches(&key, one, at(0)).map(drop),
            _ => store.remove_if_not_newer(&key, at(0)),
        };
        if let Err(error) = written {
            assert_eq!(std::env::consts::OS, "windows", "{error}");
        }
        if let Some(body) = body_of(&store, &key) {
            assert!(bodies.contains(&body), "torn or foreign body");
        }
    }
}

#[test]
fn two_processes_never_observe_a_torn_entry() {
    if let Ok(home) = std::env::var(ROLE_ENV) {
        hammer(&home);
        return;
    }
    let root = root();
    drop(store(&root));
    let exe = std::env::current_exe().expect("test binary");
    let name = "cache::persist::tier_tests::two_processes_never_observe_a_torn_entry";

    let children: Vec<_> = (0..2)
        .map(|_| {
            std::process::Command::new(&exe)
                .args([name, "--exact", "--nocapture"])
                .env(ROLE_ENV, root.home.path())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("child starts")
        })
        .collect();

    for child in children {
        let output = child.wait_with_output().expect("child ends");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert!(stdout.contains("1 passed"), "{stdout}");
    }
}

async fn ready(tier: &DiskTier) {
    assert!(tier.read(&serde_key()).await.is_none());
    assert_matches!(tier.state(), TierState::Ready(_));
}

fn put(key: &PersistKey) -> DiskOp {
    DiskOp::Put {
        key: key.clone(),
        entry: pending(key, "v", "body"),
        validated_at: at(0),
    }
}

fn set<T>(slot: &std::sync::Mutex<Option<T>>, value: Option<T>) {
    *slot.lock().expect("seam lock") = value;
}

fn seams(tier: &DiskTier) -> &StoreSeams {
    tier.seams()
}

#[tokio::test]
async fn slow_open_is_a_miss_that_does_not_degrade() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    set(&seams(&tier).open_delay, Some(Duration::from_millis(600)));

    assert!(tier.read(&serde_key()).await.is_none());
    assert_matches!(tier.state(), TierState::Opening);

    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_matches!(tier.state(), TierState::Ready(_));
}

#[tokio::test]
async fn permit_wait_timeout_does_not_degrade() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;
    let held = Arc::clone(tier.reads())
        .acquire_many_owned(8)
        .await
        .expect("open semaphore");

    assert!(tier.read(&serde_key()).await.is_none());

    assert_matches!(tier.state(), TierState::Ready(_));
    drop(held);
}

#[cfg(feature = "test-util")]
#[tokio::test]
async fn slow_read_degrades_with_one_warning_naming_path_and_reason() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;
    set(&seams(&tier).read_delay, Some(Duration::from_millis(600)));

    let output = crate::test_util::capture_tracing_output_async_at(tracing::Level::WARN, async {
        assert!(tier.read(&serde_key()).await.is_none());
        assert!(tier.read(&serde_key()).await.is_none());
    })
    .await;

    assert_matches!(tier.state(), TierState::Unavailable);
    assert_eq!(
        output.matches("disk cache unavailable").count(),
        1,
        "{output}"
    );
    assert!(output.contains(&root.dir.as_path().display().to_string()));
    assert!(output.contains("a read timed out"));
}

#[cfg(feature = "test-util")]
#[tokio::test]
async fn open_failure_warns_with_path_and_reason() {
    let home = tempfile::tempdir().expect("temp home");
    let missing = home.path().join("absent").join("home");
    let path = missing.display().to_string();
    let env = MapEnv::new()
        .with_var("HOME", &path)
        .with_var("LOCALAPPDATA", &path);
    let PersistenceTarget::Disk(dir) = PersistenceTarget::from_config(CachePersistence::Disk, &env)
    else {
        panic!("disk target");
    };
    let tier = DiskTier::new(dir.clone(), Arc::default());

    let output = crate::test_util::capture_tracing_output_async_at(tracing::Level::WARN, async {
        assert!(tier.read(&serde_key()).await.is_none());
    })
    .await;

    assert_matches!(tier.state(), TierState::Unavailable);
    assert!(
        output.contains(&dir.as_path().display().to_string()),
        "{output}"
    );
    assert!(
        output.contains("cache directory cannot be created"),
        "{output}"
    );
}

#[cfg(feature = "test-util")]
#[tokio::test]
async fn first_success_is_announced_exactly_once() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;

    let output = crate::test_util::capture_tracing_output_async_at(tracing::Level::INFO, async {
        tier.enqueue(put(&serde_key()));
        assert_eq!(tier.flush(DEADLINE).await, FlushOutcome::Drained);
        assert!(tier.read(&serde_key()).await.is_some());
        assert!(tier.read(&serde_key()).await.is_some());
    })
    .await;

    assert_eq!(
        output.matches("using the disk cache").count(),
        1,
        "{output}"
    );
}

/// Toggling persistence replaces the tier, not the announcement, which is per target (#2244).
#[cfg(feature = "test-util")]
#[tokio::test]
async fn target_is_announced_once_across_persistence_toggles() {
    let first = root();
    let second = root();
    let cache = crate::HttpCache::new();

    let output = crate::test_util::capture_tracing_output_async_at(tracing::Level::INFO, async {
        for target in [&first, &first, &second, &first] {
            cache.set_persistence(PersistenceTarget::Disk(target.dir.clone()));
            let tier = cache.disk_tier().expect("disk target");
            // The first read only opens the tier; the entry survives later toggles.
            tier.read(&serde_key()).await;
            assert_matches!(tier.state(), TierState::Ready(_));
            tier.enqueue(put(&serde_key()));
            assert_eq!(tier.flush(DEADLINE).await, FlushOutcome::Drained);
            assert!(tier.read(&serde_key()).await.is_some());
            cache.set_persistence(PersistenceTarget::Memory);
        }
    })
    .await;

    assert_eq!(
        output.matches("using the disk cache").count(),
        2,
        "{output}"
    );
    for target in [&first, &second] {
        let path = target.dir.as_path().display().to_string();
        assert_eq!(output.matches(&path).count(), 1, "{output}");
    }
}

#[tokio::test]
async fn full_queue_drops_writes_without_blocking() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;
    let keys: Vec<PersistKey> = (0..=QUEUE_OPS)
        .map(|n| key(&format!("https://index.crates.io/se/rd/crate{n}")))
        .collect();

    // No await from here on, so the single-threaded runtime cannot run the writer: the
    // outcome depends on the queue bound alone, not on how fast the disk is.
    for one in &keys {
        tier.enqueue(put(one));
    }

    let (dropped, queued) = keys.split_last().expect("non-empty");
    assert!(queued.iter().all(|key| !tier.is_stale(key)));
    assert!(tier.is_stale(dropped), "a dropped write is never read back");
}

async fn fail_writes(tier: &DiskTier, kind: io::ErrorKind, count: usize) {
    set(&seams(tier).write_error, Some(kind));
    for n in 0..count {
        tier.enqueue(put(&key(&format!("https://index.crates.io/se/rd/f{n}"))));
    }
    tier.flush(DEADLINE).await;
}

#[tokio::test]
async fn transient_write_errors_never_trip_the_breaker() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;

    fail_writes(&tier, io::ErrorKind::PermissionDenied, 20).await;

    assert_matches!(tier.state(), TierState::Ready(_));
}

#[tokio::test]
async fn unsupported_writes_trip_the_breaker() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;

    fail_writes(&tier, io::ErrorKind::Unsupported, 12).await;

    assert_matches!(tier.state(), TierState::Unavailable);
}

#[test]
fn rejected_operation_is_a_persistent_failure() {
    let error = crate::fs_probe::unsupported_rejection();

    assert_eq!(WriteFailure::of(&error), WriteFailure::Persistent);
}

#[cfg(feature = "test-util")]
#[tokio::test]
async fn eight_persistent_write_errors_degrade_with_one_warning() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;

    let output = crate::test_util::capture_tracing_output_async_at(
        tracing::Level::WARN,
        fail_writes(&tier, io::ErrorKind::StorageFull, 12),
    )
    .await;

    assert_matches!(tier.state(), TierState::Unavailable);
    assert_eq!(
        output.matches("disk cache unavailable").count(),
        1,
        "{output}"
    );
    assert_eq!(tier.flush(DEADLINE).await, FlushOutcome::Inactive);
}

#[cfg(unix)]
#[tokio::test]
async fn store_that_stops_being_private_degrades_before_the_next_write() {
    use std::os::unix::fs::PermissionsExt;

    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;
    let store_dir = root.dir.as_path().join("deps-lsp").join("http");
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");

    tier.enqueue(put(&serde_key()));
    tier.flush(DEADLINE).await;

    assert_matches!(tier.state(), TierState::Unavailable);
    assert!(find(root.home.path(), &serde_key().file_name()).is_none());
}

#[tokio::test]
async fn closed_tier_neither_reads_nor_writes() {
    let root = root();
    let tier = DiskTier::new(root.dir.clone(), Arc::default());
    ready(&tier).await;
    let before = seams(&tier).accesses.load(Ordering::SeqCst);

    tier.close();
    tier.enqueue(put(&serde_key()));
    assert!(tier.read(&serde_key()).await.is_none());

    assert_eq!(seams(&tier).accesses.load(Ordering::SeqCst), before);
}
