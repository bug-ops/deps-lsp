//! Counted filesystem probe funnel, shared by every ecosystem crate's config-file cache.
//!
//! [`crate::mtime_cache::MtimeFileCache`] claims "one stat, zero reads on a cache hit" — a
//! claim `Arc::ptr_eq` on the returned value cannot verify, since that only proves the
//! parsed *value* was reused, not that no syscall ran to get there. Counting actual
//! `stat`/`read` calls needs a single chokepoint every cache implementation routes through,
//! so the count is trustworthy across crate boundaries.
//!
//! Most wrappers below are a bare passthrough to their `std::fs` equivalent in a shipped
//! build (the exception is [`read_to_string_capped`], which adds a real size bound on top of
//! `File::open`/`Read::take`); the counters are compiled out entirely unless this crate is
//! built for its own tests or with the `test-util` feature, so counting one function's calls
//! costs nothing in production. `cfg(test)` alone cannot gate the public `snapshot` function,
//! because
//! `deps-core` is an ordinary (non-dev) dependency of `deps-cargo`/`deps-npm` — it is never
//! compiled with `cfg(test)` when a downstream crate's own tests build, so the `test-util`
//! feature is what those crates enable in their `dev-dependencies` instead.
//!
//! Any test in `deps-core`, `deps-gradle`, `deps-cargo`, `deps-npm`, `deps-nuget`,
//! `deps-maven`, `deps-swift`, or `deps-lsp` that touches `fs_probe` (directly, through
//! [`crate::mtime_cache::MtimeFileCache`], through an ecosystem's own config-file cache, or
//! through `Ecosystem::parse_manifest`) must hold [`snapshot_guard`]/[`snapshot_guard_async`]
//! for the duration of that touch — see [`snapshot_guard`]'s doc for why. Nothing enforces
//! this at compile time; run `scripts/check-fs-probe-race.sh` after adding a new
//! fs_probe-touching test in one of those eight crates to catch a missing guard before it
//! reaches CI's i686 cross-test leg (issue #806).

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// Shared upper bound on how many ancestor directories a config-file discovery walk
/// climbs, independent of whether the filesystem root has been reached.
///
/// `deps-gradle`, `deps-cargo`, `deps-npm`, and `deps-nuget` all import this canonical
/// definition directly for their own workspace-root / config-file ancestor walks, rather
/// than each declaring their own duplicate. 64 directories up is not a realistic project
/// layout — a pathologically deep or hostile tree hits this cap instead of doing unbounded
/// work per parse (CWE-400).
pub const MAX_CONFIG_ANCESTOR_DEPTH: usize = 64;

/// Directory basenames pruned from every bounded directory walk, before `.gitignore`/`.ignore`
/// are ever consulted (issue #1109).
///
/// `.gitignore` was doing double duty in `deps-cli`'s walk: attacker-controlled suppression
/// *and* the only thing keeping `node_modules/`, `target/`, `vendor/`, ... out of the scan. This
/// denylist restores the pruning without reintroducing attacker control: it is baked into the
/// binary, so a scanned repository cannot influence it. Shared with `deps-npm`'s pnpm workspace
/// member walk so both agree on which trees are never descended into.
///
/// Not exhaustive; covers the common heavy dependency/build/VCS directories across the 14
/// supported ecosystems. Dot-prefixed entries are listed too, so pruning stays uniform for
/// walks that do descend into dot directories.
pub const PRUNED_WALK_DIRECTORIES: &[&str] = &[
    // Version control
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    // JavaScript / TypeScript / Deno
    "node_modules",
    "bower_components",
    // Rust
    "target",
    // Go / PHP (Composer) / Ruby (Bundler, vendor/bundle)
    "vendor",
    // Python
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    // Ruby (Bundler)
    ".bundle",
    // Dart
    ".dart_tool",
    // Gradle
    ".gradle",
    // Swift
    ".build",
    "Pods",
    "DerivedData",
    // Generic build output, used by several ecosystems (Maven, Dart, npm builds, ...)
    "dist",
    "build",
];

/// What [`lexically_fold`] does with a `..` that has no normal component before it to fold
/// against (a leading `..`, or one right after the root).
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{LeadingParent, lexically_fold};
/// use std::path::Path;
///
/// let path = Path::new("../a");
/// assert_eq!(lexically_fold(path, LeadingParent::Clamp), Path::new("a"));
/// assert_eq!(lexically_fold(path, LeadingParent::Keep), Path::new("../a"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeadingParent {
    /// Drop it, as a real filesystem resolves `/..`.
    Clamp,
    /// Keep it, so a path that leaves its base still names that outside location.
    Keep,
}

/// Folds `.` and `x/..` pairs of `path` without touching the filesystem (no `canonicalize`, no
/// symlink resolution), treating an unfoldable `..` as `leading` says.
///
/// The folding is lexical, so after a symlinked directory `..` may name a different location
/// than the filesystem would. A relative `path` stays relative.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{LeadingParent, lexically_fold};
/// use std::path::Path;
///
/// assert_eq!(
///     lexically_fold(Path::new("app/./b/../../../x"), LeadingParent::Keep),
///     Path::new("../x")
/// );
/// ```
#[must_use]
pub fn lexically_fold(path: &Path, leading: LeadingParent) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(folded.components().next_back(), Some(Component::Normal(_))) {
                    folded.pop();
                } else if leading == LeadingParent::Keep {
                    folded.push(component);
                }
            }
            other => folded.push(other),
        }
    }
    folded
}

/// [`lexically_fold`] with [`LeadingParent::Clamp`], for absolute paths only.
///
/// Returns `None` for a relative path: its leading `..` has nothing to fold against, and
/// silently dropping it would name another file.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::lexically_normalize;
/// use std::path::Path;
///
/// let absolute = std::env::temp_dir();
/// assert_eq!(
///     lexically_normalize(&absolute.join("a/./b/../c")),
///     lexically_normalize(&absolute.join("a/c"))
/// );
/// assert!(lexically_normalize(Path::new("../a")).is_none());
/// ```
#[must_use]
pub fn lexically_normalize(path: &Path) -> Option<PathBuf> {
    path.is_absolute()
        .then(|| lexically_fold(path, LeadingParent::Clamp))
}

/// Ancestor directories of `start_dir`, inclusive, capped at [`MAX_CONFIG_ANCESTOR_DEPTH`].
///
/// Yields `start_dir` itself first, then each successive parent, stopping at whichever
/// comes first: the filesystem root, or [`MAX_CONFIG_ANCESTOR_DEPTH`] directories visited.
/// This is the single canonical replacement for the hand-written
/// `while let Some(dir) = current { if depth >= MAX_CONFIG_ANCESTOR_DEPTH { break; } ... }`
/// loop every ancestor-config-file walk in this workspace used to duplicate — the depth
/// bound is enforced by the iterator itself, so a caller cannot forget it.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::config_ancestors;
/// use std::path::Path;
///
/// let dirs: Vec<_> = config_ancestors(Path::new("/a/b/c")).collect();
/// assert_eq!(
///     dirs,
///     vec![Path::new("/a/b/c"), Path::new("/a/b"), Path::new("/a"), Path::new("/")]
/// );
/// ```
pub fn config_ancestors(start_dir: &Path) -> impl Iterator<Item = &Path> {
    std::iter::successors(Some(start_dir), |d| d.parent()).take(MAX_CONFIG_ANCESTOR_DEPTH)
}

#[cfg(any(test, feature = "test-util"))]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(any(test, feature = "test-util"))]
static STAT_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(any(test, feature = "test-util"))]
static READ_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Counted wrapper around [`std::fs::metadata`].
///
/// # Errors
///
/// Returns an error under the same conditions as [`std::fs::metadata`] — most commonly,
/// `path` does not exist or is not accessible.
pub fn metadata(path: &Path) -> std::io::Result<std::fs::Metadata> {
    #[cfg(any(test, feature = "test-util"))]
    STAT_COUNT.fetch_add(1, Ordering::Relaxed);
    std::fs::metadata(path)
}

/// Reads at most `max_bytes + 1` bytes from an already-open `file` and returns `Ok(None)` if
/// that read produced more than `max_bytes` — shared body for [`read_to_string_capped`] and
/// [`read_to_string_capped_no_follow`], which differ only in how they obtain `file`.
fn read_capped(
    file: std::fs::File,
    max_bytes: u64,
    path: &Path,
    completeness: ReadCompleteness,
) -> std::io::Result<Option<String>> {
    read_capped_bytes(file, max_bytes, path, completeness, ReadContent::Text)?
        .map(|buf| {
            String::from_utf8(buf)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.utf8_error()))
        })
        .transpose()
}

/// Byte-level core of [`read_capped`]: no UTF-8 validation.
///
/// `completeness` verifies the read against the handle's reported length; a failure keeps its
/// kind and gains `path` in the message.
fn read_capped_bytes(
    file: std::fs::File,
    max_bytes: u64,
    path: &Path,
    completeness: ReadCompleteness,
    content: ReadContent,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    completeness
        .check(&buf, max_bytes, content)
        .map_err(|error| {
            std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
        })?;
    Ok((buf.len() as u64 <= max_bytes).then_some(buf))
}

/// Counted, size-bounded wrapper around [`std::fs::File::open`] + [`Read::take`].
///
/// Reads at most `max_bytes + 1` bytes and returns `Ok(None)` if that read produced more than
/// `max_bytes` — the one extra byte is what distinguishes "exactly `max_bytes` long" from
/// "longer than `max_bytes`" without reading the whole (potentially huge) file. Unlike a
/// `stat`-then-`read_to_string` sequence, this bound is enforced by the read call itself, so
/// it holds even if the file grows, or is swapped via a symlink, between a caller's earlier
/// `stat` and this call.
///
/// This follows symlinks, matching [`std::fs::File::open`]'s own default — the right choice
/// for every existing caller (ecosystem config-file discovery, `deps-lsp`'s
/// `--follow-symlinks` mode), which read *through* an encountered symlink deliberately. A
/// caller that must instead refuse a symlinked path outright wants
/// [`read_to_string_capped_no_follow`].
///
/// # Errors
///
/// Returns an error under the same conditions as [`std::fs::read_to_string`] — most commonly,
/// `path` does not exist, is not accessible, or the bounded content is not valid UTF-8.
pub fn read_to_string_capped(path: &Path, max_bytes: u64) -> std::io::Result<Option<String>> {
    #[cfg(any(test, feature = "test-util"))]
    READ_COUNT.fetch_add(1, Ordering::Relaxed);
    let file = std::fs::File::open(path)?;
    read_capped(file, max_bytes, path, ReadCompleteness::Unchecked)
}

/// Like [`read_to_string_capped`], but refuses to read through a symlinked `path`.
///
/// The single call that opens `path` is itself given the `O_NOFOLLOW` flag, so there is no
/// gap between checking for a symlink and reading through it (code review finding 2, #1329: a
/// separate `symlink_metadata` check followed by a plain, symlink-following open left a
/// check-then-open TOCTOU race — an attacker with write access to the manifest's directory
/// could swap in a symlink between the two calls).
///
/// On every Unix target (Linux on all architectures, macOS, and the BSDs), the kernel enforces
/// this atomically via `libc::O_NOFOLLOW` on the `open(2)` call — a symlinked `path` fails the
/// open outright, with no content ever read either way; this function then classifies that
/// failure into the distinct, well-worded error described below rather than a generic read
/// failure. On Windows the open passes `FILE_FLAG_OPEN_REPARSE_POINT`, so a symlink or junction
/// is opened as itself rather than followed, and the opened handle's own metadata is checked —
/// also race-free. Other platforms fall back to a `symlink_metadata` check immediately before
/// the open — not atomic, but narrowed to two back-to-back syscalls.
///
/// # Errors
///
/// Returns an error under the same conditions as [`read_to_string_capped`], plus
/// [`std::io::ErrorKind::InvalidInput`] (matching [`write_atomic`]'s own symlink-refusal
/// error kind) when `path`'s final component is a symlink. On Windows a directory
/// symlink or junction is still refused but may yield `PermissionDenied` instead. A complete
/// reparse-point read ending in a NUL byte is refused with `InvalidData` (#2173).
pub fn read_to_string_capped_no_follow(
    path: &Path,
    max_bytes: u64,
) -> std::io::Result<Option<String>> {
    #[cfg(any(test, feature = "test-util"))]
    READ_COUNT.fetch_add(1, Ordering::Relaxed);
    let file = open_no_follow(path)?;
    let completeness = ReadCompleteness::of_no_follow_handle(&file)?;
    read_capped(file, max_bytes, path, completeness)
}

/// Reads `path` without following a symlinked final component, returning raw bytes.
///
/// `Ok(None)` means the file is larger than `max_bytes`. No UTF-8 validation is done.
///
/// The bytes are treated as text for the Windows reparse-point completeness check: a complete
/// read ending in a NUL byte is refused (#2173). Callers of binary-framed content use
/// [`read_capped_no_follow_with_metadata`].
///
/// # Errors
///
/// Same conditions as [`read_to_string_capped_no_follow`].
pub fn read_capped_no_follow(path: &Path, max_bytes: u64) -> std::io::Result<Option<Vec<u8>>> {
    #[cfg(any(test, feature = "test-util"))]
    READ_COUNT.fetch_add(1, Ordering::Relaxed);
    let file = open_no_follow(path)?;
    let completeness = ReadCompleteness::of_no_follow_handle(&file)?;
    read_capped_bytes(file, max_bytes, path, completeness, ReadContent::Text)
}

/// How [`write_atomic_bytes_with`] chooses the permissions of the replacement file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMode {
    /// Copy the existing target's permissions, as [`write_atomic`] does.
    PreserveTarget,
    /// Owner-only access (`0600` on Unix); never copies the target's permissions.
    OwnerOnly,
}

/// Options for [`write_atomic_bytes_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicWrite {
    /// Permission policy for the replacement file.
    pub mode: FileMode,
    /// Modification time stamped on the temp file before the rename, if any.
    pub modified: Option<std::time::SystemTime>,
}

/// Options that reproduce [`write_atomic`]'s historical behavior.
const LEGACY_ATOMIC_WRITE: AtomicWrite = AtomicWrite {
    mode: FileMode::PreserveTarget,
    modified: None,
};

/// Atomically replaces `path` with `content` under explicit [`AtomicWrite`] options.
///
/// Same temp-file-then-rename flow as [`write_atomic`]: a symlinked final component is
/// refused, the temp file is created `create_new` at `0600` on Unix, and it is removed on
/// every error path. [`FileMode::OwnerOnly`] keeps the `0600` temp mode and never copies the
/// target's permissions; [`FileMode::PreserveTarget`] copies them as [`write_atomic`] does.
/// When `modified` is set, the closed temp file is renamed to a second temp name, stamped
/// there and only then renamed over `path`, so the target is never observable with a
/// mismatching mtime. The extra rename keeps the stamp on SMB mounts, including
/// `nostrictsync` ones (#2254).
///
/// The content is flushed before the stamp and the stamp itself is not flushed. A crash or
/// power loss may therefore keep the renamed file with the time of its write instead of
/// `modified`; the content is not affected. A caller that reads the mtime as an age then sees
/// such a file as newer than `modified` by at most the delay between `modified` and the write.
///
/// # Errors
///
/// Same conditions as [`write_atomic`], plus any failure to set the modification time or to
/// rename or reopen the temp file for it. In particular, on Unix a
/// [`FileMode::PreserveTarget`] write with `modified` set returns
/// [`std::io::ErrorKind::PermissionDenied`], leaving the target unchanged, when the target's
/// mode lacks owner read (for a non-root user).
///
/// The second temp name is not reserved with `create_new`: a file already there, which takes
/// write access to the directory or a same-process write whose clock reads one nanosecond
/// later, is replaced.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{AtomicWrite, FileMode, write_atomic_bytes_with};
///
/// let dir = std::env::temp_dir().join(format!("deps-core-doc-{}", std::process::id()));
/// std::fs::create_dir_all(&dir)?;
/// let path = dir.join("entry");
/// let options = AtomicWrite { mode: FileMode::OwnerOnly, modified: None };
/// write_atomic_bytes_with(&path, b"payload", options)?;
/// assert_eq!(std::fs::read(&path)?, b"payload");
/// std::fs::remove_dir_all(&dir)?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn write_atomic_bytes_with(
    path: &Path,
    content: &[u8],
    options: AtomicWrite,
) -> std::io::Result<()> {
    write_atomic_impl(path, content, options)
}

/// Reads `path` without following a symlink, returning the bytes and the [`std::fs::Metadata`]
/// of the very handle they were read from.
///
/// On Unix the file is opened `O_NOFOLLOW | O_NONBLOCK`, so a FIFO cannot block the open;
/// anything that is not a regular file is then rejected. `Ok(None)` means the file is larger
/// than `max_bytes`.
///
/// # Errors
///
/// Same conditions as [`read_capped_no_follow`], plus
/// [`std::io::ErrorKind::InvalidInput`] when `path` is not a regular file.
///
/// The bytes are binary-framed content, so the trailing-NUL refusal of the text readers does
/// not apply (#2173).
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::read_capped_no_follow_with_metadata;
///
/// let dir = std::env::temp_dir().join(format!("deps-core-doc-read-{}", std::process::id()));
/// std::fs::create_dir_all(&dir)?;
/// let path = dir.join("entry");
/// std::fs::write(&path, b"payload")?;
///
/// let (bytes, metadata) = read_capped_no_follow_with_metadata(&path, 1024)?
///     .expect("under the cap");
/// assert_eq!(bytes, b"payload");
/// assert_eq!(metadata.len(), 7);
/// assert!(read_capped_no_follow_with_metadata(&path, 3)?.is_none());
/// std::fs::remove_dir_all(&dir)?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn read_capped_no_follow_with_metadata(
    path: &Path,
    max_bytes: u64,
) -> std::io::Result<Option<(Vec<u8>, std::fs::Metadata)>> {
    #[cfg(any(test, feature = "test-util"))]
    READ_COUNT.fetch_add(1, Ordering::Relaxed);
    let mut read_only = std::fs::OpenOptions::new();
    read_only.read(true);
    let (file, metadata) = open_regular_no_follow(path, read_only)?;
    let completeness = ReadCompleteness::of_no_follow_handle(&file)?;
    Ok(
        read_capped_bytes(file, max_bytes, path, completeness, ReadContent::Binary)?
            .map(|bytes| (bytes, metadata)),
    )
}

/// Opens `path` for reading and writing, without truncating, so its mtime can be restamped
/// through the same handle that was used to validate it.
///
/// A symlinked final component is refused: atomically via `O_NOFOLLOW` on Unix, via
/// `FILE_FLAG_OPEN_REPARSE_POINT` plus a check of the opened handle on Windows, and via a
/// `symlink_metadata` check immediately before the write-access open elsewhere.
///
/// # Errors
///
/// Returns `NotFound` when `path` is missing, [`std::io::ErrorKind::InvalidInput`] when its
/// final component is a symlink or the handle is not a regular file, or the underlying open
/// error. On Unix the open is `O_NONBLOCK`, so a planted FIFO cannot hang it. On Windows a
/// directory symlink or junction is still refused but may yield `PermissionDenied` instead.
///
/// Callers that validate the file's metadata (owner, mode) must `fstat` the returned handle,
/// not re-stat the path.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::open_for_restamp;
/// use std::time::{Duration, SystemTime};
///
/// let dir = std::env::temp_dir().join(format!("deps-core-doc-restamp-{}", std::process::id()));
/// std::fs::create_dir_all(&dir)?;
/// let path = dir.join("entry");
/// std::fs::write(&path, b"payload")?;
///
/// let stamp = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
/// open_for_restamp(&path)?.set_modified(stamp)?;
/// assert_eq!(std::fs::metadata(&path)?.modified()?, stamp);
/// assert_eq!(std::fs::read(&path)?, b"payload");
/// std::fs::remove_dir_all(&dir)?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn open_for_restamp(path: &Path) -> std::io::Result<std::fs::File> {
    let mut read_write = std::fs::OpenOptions::new();
    read_write.read(true).write(true);
    open_regular_no_follow(path, read_write).map(|(file, _)| file)
}

/// Atomically replaces `path` with `content`, with the guarantees of [`write_atomic`].
///
/// # Errors
///
/// Same conditions as [`write_atomic`].
pub fn write_atomic_bytes(path: &Path, content: &[u8]) -> std::io::Result<()> {
    write_atomic_impl(path, content, LEGACY_ATOMIC_WRITE)
}

/// `std::io::ErrorKind::FilesystemLoop` (the semantically exact kind for this) is still an
/// unstable library feature (`io_error_more`, rust-lang/rust#86442) — `InvalidInput` is the
/// stable kind [`write_atomic`]'s own symlink refusal already uses, so this matches that
/// existing convention instead of introducing a second, inconsistent error shape.
fn symlink_refused_error(path: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "refusing to read through a symlinked path: {}",
            path.display()
        ),
    )
}

/// Whether opening a path may block (e.g. on a FIFO).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenBlocking {
    Allow,
    NonBlocking,
}

impl OpenBlocking {
    #[cfg(unix)]
    const fn flags(self) -> i32 {
        match self {
            Self::Allow => 0,
            Self::NonBlocking => libc::O_NONBLOCK,
        }
    }
}

/// The temp file name `write_atomic` stages `file_name` under:
/// `{file_name}.deps-cli-{pid}-{nanos}.tmp`.
///
/// Shared with the disk-cache prune classifier so writer and pruner cannot drift apart.
pub(crate) fn atomic_temp_file_name(file_name: &OsStr, pid: u32, nanos: u128) -> String {
    format!("{}.deps-cli-{pid}-{nanos}.tmp", file_name.to_string_lossy())
}

#[cfg(all(test, unix))]
mod open_blocking_tests;

/// Whether a capped read must be verified against the length the opened handle reported.
///
/// Reparse-point files on Windows (WOF, dedup, cloud placeholders) can yield a short or
/// zero-filled read when a filter may be bypassed; `Exact` makes such a read fail closed.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "`Exact` is only constructed for Windows reparse-point handles"
    )
)]
enum ReadCompleteness {
    /// No verification; the read is taken as is.
    Unchecked,
    /// The handle reported this logical length; the read must cover it (up to the cap).
    Exact(u64),
}

impl ReadCompleteness {
    /// Classifies an already-opened no-follow handle.
    ///
    /// On Windows a handle carrying `FILE_ATTRIBUTE_REPARSE_POINT` (a non-symlink reparse point,
    /// since symlinks were already refused) is `Exact` to its reported length; every other
    /// handle gets `Unchecked`. Windows costs one extra handle-metadata query per read; other
    /// targets cost none.
    #[cfg(windows)]
    fn of_no_follow_handle(file: &std::fs::File) -> std::io::Result<Self> {
        use std::os::windows::fs::MetadataExt;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

        let metadata = file.metadata()?;
        // A real reparse point that is not a symlink needs a filter driver, so a test forces the
        // classification to pin which `ReadContent` each public reader passes.
        #[cfg(test)]
        if FORCE_EXACT_COMPLETENESS.with(std::cell::Cell::get) {
            return Ok(Self::Exact(metadata.len()));
        }
        Ok(
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                Self::Unchecked
            } else {
                Self::Exact(metadata.len())
            },
        )
    }

    /// Non-Windows targets never need a completeness check.
    #[cfg(not(windows))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "signature shared with the Windows variant"
    )]
    const fn of_no_follow_handle(_file: &std::fs::File) -> std::io::Result<Self> {
        Ok(Self::Unchecked)
    }

    /// Verifies `bytes` against the expected length under the `max_bytes` cap.
    ///
    /// # Errors
    ///
    /// `UnexpectedEof` for a read shorter than `min(len, max_bytes + 1)`, `InvalidData` for a
    /// non-empty, all-zero read, and, for `Text` only, a read within the cap that ends in a NUL
    /// byte (the zero-filled tail of a partially rehydrated file, #2173). `Unchecked` always
    /// succeeds.
    fn check(self, bytes: &[u8], max_bytes: u64, content: ReadContent) -> std::io::Result<()> {
        let Self::Exact(len) = self else {
            return Ok(());
        };
        let read = bytes.len() as u64;
        let expected = len.min(max_bytes.saturating_add(1));
        if read < expected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("short read: expected {expected} bytes, read {read}"),
            ));
        }
        if !bytes.is_empty() && bytes.iter().all(|&byte| byte == 0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("read returned {read} zero bytes"),
            ));
        }
        if content == ReadContent::Text && read <= max_bytes && bytes.last() == Some(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "text read ends in a NUL byte (zero-filled tail)",
            ));
        }
        Ok(())
    }
}

/// What the bytes of a capped read are, so [`ReadCompleteness::check`] can apply the rules that
/// only make sense for one kind of content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadContent {
    /// Text (config, manifests, snapshots): a complete read never legitimately ends in NUL.
    Text,
    /// Binary-framed content: a trailing NUL byte is ordinary data.
    Binary,
}

#[cfg(test)]
mod read_completeness_tests;
#[cfg(test)]
mod read_content_tests;
#[cfg(all(test, windows))]
mod reader_content_wiring_tests;

#[cfg(all(test, windows))]
thread_local! {
    /// Makes [`ReadCompleteness::of_no_follow_handle`] verify every handle on this thread.
    static FORCE_EXACT_COMPLETENESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn open_regular_no_follow(
    path: &Path,
    options: std::fs::OpenOptions,
) -> std::io::Result<(std::fs::File, std::fs::Metadata)> {
    let file = open_no_follow_with(path, options, OpenBlocking::NonBlocking)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not a regular file: {}", path.display()),
        ));
    }
    Ok((file, metadata))
}

fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut read_only = std::fs::OpenOptions::new();
    read_only.read(true);
    open_no_follow_with(path, read_only, OpenBlocking::Allow)
}

#[cfg(unix)]
fn open_no_follow_with(
    path: &Path,
    mut options: std::fs::OpenOptions,
    blocking: OpenBlocking,
) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    // The `O_NOFOLLOW` open itself is the atomic, race-free enforcement — it fails (ELOOP) if
    // `path`'s final component is a symlink, with no window between checking and opening. The
    // `symlink_metadata` call below runs only *after* that open already failed, purely to
    // classify the error into a specific, well-worded message; it is not security-load-bearing
    // (by this point nothing has been read either way) and cannot reintroduce the race this
    // function exists to close.
    options
        .custom_flags(libc::O_NOFOLLOW | blocking.flags())
        .open(path)
        .map_err(|error| {
            if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                symlink_refused_error(path)
            } else {
                error
            }
        })
}

#[cfg(windows)]
fn open_no_follow_with(
    path: &Path,
    mut options: std::fs::OpenOptions,
    _blocking: OpenBlocking,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    // Opening with `FILE_FLAG_OPEN_REPARSE_POINT` yields a handle to the reparse point itself
    // instead of following it, so the check on that same handle cannot race a swap. std reports
    // only name-surrogate reparse points (symlinks, junctions) as `is_symlink`, so dedup/WOF/
    // cloud placeholder files are not refused. Such a handle may bypass its filter, so the read
    // may be short or zero-filled; `ReadCompleteness` makes that fail loudly. A partially
    // rehydrated dedup file (real prefix, zeroed tail) still passes that check (#2158).
    let file = options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_type().is_symlink() {
        return Err(symlink_refused_error(path));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_no_follow_with(
    path: &Path,
    options: std::fs::OpenOptions,
    _blocking: OpenBlocking,
) -> std::io::Result<std::fs::File> {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(symlink_refused_error(path));
    }
    options.open(path)
}

/// Atomically writes `content` to `path` (issue #1329, `deps-cli update`'s write path).
///
/// Refuses to write when `path`'s final path component is itself a symlink — checked via
/// [`std::fs::symlink_metadata`] before any temp file is created, so neither the symlink nor
/// its target is ever touched. Otherwise creates a temp file in `path`'s own directory via
/// `OpenOptions::create_new(true)` (`O_CREAT|O_EXCL`, closing the classic
/// symlink-pre-creation race by open-mode rather than by name unpredictability — anything,
/// including a dangling symlink, already at the temp path makes this call fail with
/// `AlreadyExists`). On Unix, the temp file is created directly at mode `0600` (via
/// `OpenOptionsExt::mode`), **not** the default `0644`-under-typical-umask a bare
/// `create_new` would produce — the temp path is a predictable, guessable name
/// (`{name}.deps-cli-{pid}-{nanos}.tmp`), and a window where it is world-readable under any
/// default mode would let another local user on the same host read the content before this
/// function ever gets to widen the permissions back. `path`'s original permissions are then
/// copied onto the **open temp handle** before writing any content, widening `0600` back to
/// the original's actual mode (e.g. `0644`) if that was ever narrower than the default. The
/// content is written and flushed (`sync_all`, or a plain `fsync` where the filesystem rejects
/// the `F_FULLFSYNC` that `sync_all` issues on Apple targets, as macOS `smbfs` does), then
/// [`std::fs::rename`]d over `path`. On non-Unix
/// platforms the permission-copy step is skipped entirely (no Unix mode bits exist to copy)
/// — the destination directory's inherited ACL governs the renamed file instead. The temp
/// file is removed on every error path before returning.
///
/// **Accepted limitations**: the flush covers only the temp file's own content durability (and
/// after the plain `fsync` fallback not the drive's write cache), not the `rename`'s
/// directory-entry durability — that would additionally need the parent
/// directory itself fsynced, which this function does not do. This function alone does not
/// close the write-time TOCTOU window either: callers that need to detect a concurrent
/// modification between planning and writing must re-read and byte-compare the original
/// content themselves before calling this function (`rename(2)` has no compare-and-swap
/// primitive). `fs::rename`'s positive property — a target-side symlink is *replaced*, not
/// followed — is relied on deliberately here; do not "simplify" this to `fs::write`. A
/// pre-created file already sitting at the generated temp path makes `create_new` fail
/// outright (never silently overwritten) — this also means an attacker who can predict a
/// future invocation's `pid`/timestamp and pre-creates that exact path can wedge that one
/// `update` run; accepted, since the attacker already needs write access to the manifest's
/// own directory to do so, at which point tampering with the manifest directly is simpler.
///
/// # Errors
///
/// Returns an error if `path`'s final path component is a symlink, if the temp file cannot
/// be created (including because something already exists at the generated temp path) or
/// written, or if the rename fails.
pub fn write_atomic(path: &Path, content: &str) -> std::io::Result<()> {
    write_atomic_impl(path, content.as_bytes(), LEGACY_ATOMIC_WRITE)
}

fn write_atomic_impl(path: &Path, content: &[u8], options: AtomicWrite) -> std::io::Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to write through a symlinked manifest path: {}",
                path.display()
            ),
        ));
    }

    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "manifest path has no file name",
        )
    })?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or_default(|d| d.as_nanos());
    let [tmp_path, restage_path] = temp_paths(dir, file_name, nanos);

    let mut open_options = std::fs::OpenOptions::new();
    open_options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Created narrow (0600), then widened to the original file's actual mode below —
        // never briefly world-readable at the default `0644`-under-typical-umask a bare
        // `create_new` would produce.
        open_options.mode(0o600);
    }
    let file = open_options.open(&tmp_path)?;

    let paths = StagePaths {
        staged: &tmp_path,
        restaged: &restage_path,
        target: path,
    };
    write_atomic_content(file, paths, content, options)
}

/// Where one write is staged and where it is stamped. The two must differ, or the first rename
/// is a no-op and the stamp loses its protection (#2254); both have the one temp-name shape, so
/// whatever recognizes a temp file recognizes both.
fn temp_paths(dir: &Path, file_name: &OsStr, nanos: u128) -> [PathBuf; 2] {
    [nanos, nanos + 1]
        .map(|nanos| dir.join(atomic_temp_file_name(file_name, std::process::id(), nanos)))
}

/// [`write_atomic`]'s permission-copy step, split out so the temp-handle permission set always
/// happens before any content byte is written.
fn write_atomic_content(
    file: std::fs::File,
    paths: StagePaths<'_>,
    content: &[u8],
    options: AtomicWrite,
) -> std::io::Result<()> {
    #[cfg(unix)]
    if options.mode == FileMode::PreserveTarget
        && let Ok(original_meta) = std::fs::metadata(paths.target)
        && let Err(error) = file.set_permissions(original_meta.permissions())
    {
        let _ = std::fs::remove_file(paths.staged);
        return Err(error);
    }

    write_and_publish(&OsStagingFs, file, paths, content, options.modified)
}

/// The operations of a staged file that [`write_and_publish`] orders.
///
/// A trait so tests can model a filesystem that replaces the modification time behind the
/// writer's back.
trait StagedFile: Write {
    /// The strongest flush the platform offers.
    fn full_sync(&self) -> std::io::Result<()>;
    /// `fsync(2)`, which differs from [`Self::full_sync`] only on Apple targets.
    fn plain_sync(&self) -> std::io::Result<()>;
    fn stamp(&self, modified: std::time::SystemTime) -> std::io::Result<()>;
}

impl StagedFile for std::fs::File {
    fn full_sync(&self) -> std::io::Result<()> {
        self.sync_all()
    }

    // `sync_all` is `fcntl(F_FULLFSYNC)` here, which macOS `smbfs` rejects.
    #[cfg(target_vendor = "apple")]
    fn plain_sync(&self) -> std::io::Result<()> {
        rustix::io::retry_on_intr(|| rustix::fs::fsync(self)).map_err(Into::into)
    }

    #[cfg(not(target_vendor = "apple"))]
    fn plain_sync(&self) -> std::io::Result<()> {
        self.sync_all()
    }

    fn stamp(&self, modified: std::time::SystemTime) -> std::io::Result<()> {
        self.set_modified(modified)
    }
}

/// The directory operations [`write_and_publish`] orders around a staged file.
trait StagingFs {
    /// Opens a closed temp file to stamp it, refusing a symlink.
    fn open_for_stamp(&self, path: &Path) -> std::io::Result<impl StagedFile>;
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()>;
    fn remove(&self, path: &Path) -> std::io::Result<()>;
}

struct OsStagingFs;

impl StagingFs for OsStagingFs {
    fn open_for_stamp(&self, path: &Path) -> std::io::Result<impl StagedFile> {
        // Setting times needs no write access on Unix, and a preserved mode may deny it.
        #[cfg(unix)]
        {
            let mut read_only = std::fs::OpenOptions::new();
            read_only.read(true);
            open_regular_no_follow(path, read_only).map(|(file, _)| file)
        }
        #[cfg(not(unix))]
        open_for_restamp(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::rename(from, to)
    }

    fn remove(&self, path: &Path) -> std::io::Result<()> {
        std::fs::remove_file(path)
    }
}

/// The names one atomic write goes through; `restaged` is used only to stamp.
#[derive(Clone, Copy)]
struct StagePaths<'a> {
    staged: &'a Path,
    restaged: &'a Path,
    target: &'a Path,
}

/// Writes `content` into the staged `file`, closes it and renames it over the target, applying
/// `modified` first when given. On failure the temp file is removed under whichever name this
/// call gave it; `restaged` is left alone unless the first rename succeeded.
///
/// Nothing reserves `restaged` the way `create_new` reserves `staged`: the first rename replaces
/// whatever is there (a symlink is replaced, not followed).
///
/// The stamp is set on a handle opened after the writing handle was closed and the file renamed
/// once, and nothing flushes afterwards: an SMB client may otherwise send the written data (and
/// with it the server's write time) after the stamp, on a flush or, with `nostrictsync`, on the
/// deferred close that a rename forces (#2254).
fn write_and_publish(
    fs: &impl StagingFs,
    file: impl StagedFile,
    paths: StagePaths<'_>,
    content: &[u8],
    modified: Option<std::time::SystemTime>,
) -> std::io::Result<()> {
    let first_destination = match modified {
        Some(_) => paths.restaged,
        None => paths.target,
    };
    write_and_close(file, content)
        .and_then(|()| fs.rename(paths.staged, first_destination))
        .inspect_err(|_| {
            let _ = fs.remove(paths.staged);
        })?;
    let Some(modified) = modified else {
        return Ok(());
    };
    fs.open_for_stamp(paths.restaged)
        .and_then(|file| file.stamp(modified))
        .and_then(|()| fs.rename(paths.restaged, paths.target))
        .inspect_err(|_| {
            let _ = fs.remove(paths.restaged);
        })
}

/// Writes and flushes `content`; takes the handle by value so it is closed on return.
fn write_and_close(mut file: impl StagedFile, content: &[u8]) -> std::io::Result<()> {
    file.write_all(content)?;
    flush_to_disk(&file)
}

/// The error a filesystem without `F_FULLFSYNC` returns: on Apple the raw errno, not a kind.
#[cfg(test)]
pub(crate) fn unsupported_rejection() -> std::io::Error {
    #[cfg(target_vendor = "apple")]
    return std::io::Error::from_raw_os_error(libc::ENOTSUP);
    #[cfg(not(target_vendor = "apple"))]
    std::io::ErrorKind::Unsupported.into()
}

/// Whether the filesystem rejected the operation itself.
pub(crate) fn is_unsupported(error: &std::io::Error) -> bool {
    // std on the MSRV leaves Apple's `ENOTSUP` uncategorized instead of `Unsupported`.
    #[cfg(target_vendor = "apple")]
    if error.raw_os_error() == Some(libc::ENOTSUP) {
        return true;
    }
    error.kind() == std::io::ErrorKind::Unsupported
}

/// Flushes `file`, falling back to the plain flush where the full one is unsupported (#2258).
/// Never skips it: without a flush before the stamp, the stamp is lost on SMB.
fn flush_to_disk(file: &impl StagedFile) -> std::io::Result<()> {
    match file.full_sync() {
        Err(error) if is_unsupported(&error) => file.plain_sync(),
        result => result,
    }
}

/// Whether `path` exists and is a regular file — `false` on any error, including a missing
/// path.
///
/// Deliberately rejects a FIFO, socket, character device, or directory at `path`: unlike a
/// regular file, reading one of those can **block the calling thread indefinitely**, which
/// would stall the parse. [`std::fs::metadata`] follows symlinks, so a symlinked regular
/// file still resolves as a file here.
///
/// Callers that already hold a [`std::fs::Metadata`] from [`metadata`] (as
/// [`crate::mtime_cache::MtimeFileCache`] does) should call `.is_file()` on it directly
/// rather than re-probing through here.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::is_file;
/// use std::path::Path;
///
/// assert!(!is_file(Path::new("/nonexistent/path/to/nowhere")));
/// ```
#[must_use]
pub fn is_file(path: &Path) -> bool {
    metadata(path).is_ok_and(|m| m.is_file())
}

/// Whether `path` exists — `false` on any error, including a missing path.
#[must_use]
pub fn exists(path: &Path) -> bool {
    metadata(path).is_ok()
}

/// The current `(stat_count, read_count)` totals.
///
/// For a test to snapshot before an operation and diff against afterward — never a global
/// "reset to zero", since `cargo nextest` gives each test its own process but a bare
/// count-from-zero would still race a hypothetical future multi-threaded runner.
#[cfg(any(test, feature = "test-util"))]
#[must_use]
pub fn snapshot() -> (usize, usize) {
    (
        STAT_COUNT.load(Ordering::Relaxed),
        READ_COUNT.load(Ordering::Relaxed),
    )
}

/// Backing lock for [`snapshot_guard`]/[`snapshot_guard_async`] — shared so a sync and an
/// async caller serialize against each other, not just against callers of the same function.
#[cfg(any(test, feature = "test-util"))]
static SNAPSHOT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serializes a `snapshot`-before/operation/`snapshot`-after/assert section, run from a plain
/// (non-async) test, against every other test doing the same.
///
/// [`snapshot`] reads the process-global `STAT_COUNT`/`READ_COUNT` counters, so a
/// before/after diff is only race-free when nothing else touches `fs_probe` between the two
/// calls. `cargo nextest run` gives each test its own process, which happens to make that
/// true — but plain `cargo test` runs every test in one multi-threaded process, where a
/// concurrently running `fs_probe`-touching test can bump the same counters mid-section and
/// produce a spurious failure. Hold this guard for the whole section under measurement
/// (both `snapshot()` calls and everything between them), not just around the calls
/// themselves, so no other snapshot-based test can interleave.
///
/// This is not limited to tests that themselves diff a snapshot: **every** test in the same
/// binary that calls an `fs_probe`-touching function (directly or transitively, e.g. through
/// [`crate::mtime_cache::MtimeFileCache`] or an ecosystem's own config-file cache) must also
/// acquire this guard for the duration of that call — otherwise it can still bump the
/// counters mid-diff even though it never calls [`snapshot`] itself. Verified empirically:
/// guarding only the diffing test left `deps-gradle`'s and `deps-core`'s own snapshot-diff
/// tests flaky under plain `cargo test` (siblings in the same file that call the same
/// instrumented function without diffing were still free to interleave) until every
/// fs_probe-touching test in those files took the guard too.
///
/// Use [`snapshot_guard_async`] instead from an `async fn` test. For a test that needs a
/// runtime, prefer [`crate::test_util::block_on_guarded`], which holds this guard outside the
/// runtime so detached tasks cannot outlive it.
///
/// # Panics
///
/// Panics if called from inside an async execution context (e.g. from within a
/// `#[tokio::test] async fn` — use [`snapshot_guard_async`] there instead).
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{snapshot, snapshot_guard};
///
/// let _guard = snapshot_guard();
/// let (stats_before, _) = snapshot();
/// // ... perform the operation under test ...
/// let (stats_after, _) = snapshot();
/// assert!(stats_after >= stats_before);
/// ```
#[cfg(any(test, feature = "test-util"))]
#[must_use = "dropping the guard immediately releases it, guarding nothing — bind it to a \
              named variable (e.g. `let _guard = snapshot_guard();`) held for the whole \
              measured section"]
pub fn snapshot_guard() -> tokio::sync::MutexGuard<'static, ()> {
    SNAPSHOT_LOCK.blocking_lock()
}

/// Async counterpart of [`snapshot_guard`], for a test whose measured section spans an
/// `.await` point (e.g. an async `load_document_from_disk` call).
///
/// A `std::sync::MutexGuard` held across an `.await` would stall the runtime for the
/// duration of the wait — this returns a `tokio::sync::MutexGuard` instead, which is safe to
/// hold across `.await`.
///
/// A test that builds its own runtime should use [`crate::test_util::block_on_guarded`]
/// instead: this guard is released before the runtime is dropped, so tasks still running at
/// drop can bump the counters unguarded.
///
/// # Panics
///
/// Never panics — unlike [`snapshot_guard`], this is always safe to call from an async
/// execution context, since it yields to the runtime instead of blocking the thread.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{snapshot, snapshot_guard_async};
///
/// # #[tokio::main]
/// # async fn main() {
/// let _guard = snapshot_guard_async().await;
/// let (stats_before, _) = snapshot();
/// // ... perform the async operation under test ...
/// let (stats_after, _) = snapshot();
/// assert!(stats_after >= stats_before);
/// # }
/// ```
#[cfg(any(test, feature = "test-util"))]
#[must_use = "dropping the guard immediately releases it, guarding nothing — bind it to a \
              named variable (e.g. `let _guard = snapshot_guard_async().await;`) held for the \
              whole measured section"]
pub async fn snapshot_guard_async() -> tokio::sync::MutexGuard<'static, ()> {
    SNAPSHOT_LOCK.lock().await
}

/// Whether some holder currently owns the snapshot lock, for invariant tests of the guard
/// helpers.
#[cfg(test)]
pub(crate) fn snapshot_lock_is_held() -> bool {
    SNAPSHOT_LOCK.try_lock().is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexically_fold_leading_parent_policies() {
        for (input, clamped, kept) in [
            ("a/./b/../c", "a/c", "a/c"),
            ("../a", "a", "../a"),
            ("../../a", "a", "../../a"),
            ("a/../../b", "b", "../b"),
            ("/../x", "/x", "/../x"),
            ("./a", "a", "a"),
        ] {
            let path = Path::new(input);
            assert_eq!(
                lexically_fold(path, LeadingParent::Clamp),
                PathBuf::from(clamped),
                "{input}"
            );
            assert_eq!(
                lexically_fold(path, LeadingParent::Keep),
                PathBuf::from(kept),
                "{input}"
            );
        }
    }

    #[test]
    fn read_to_string_capped_returns_content_under_cap() {
        // Held per `snapshot_guard`'s doc: this module's own tests call the very functions
        // instrumented for counting, and run in the same test binary as other modules'
        // (e.g. `mtime_cache`'s) diffing tests.
        let _guard = snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("small.txt");
        std::fs::write(&path, "hello").unwrap();

        assert_eq!(
            read_to_string_capped(&path, 1024).unwrap().as_deref(),
            Some("hello")
        );
    }

    /// A file exactly at the cap must be read in full, not rejected as one byte too many —
    /// an off-by-one here would falsely reject every file that happens to land exactly on
    /// the boundary.
    #[test]
    fn read_to_string_capped_accepts_content_exactly_at_cap() {
        // See the comment in `read_to_string_capped_returns_content_under_cap` on why this
        // guard is needed here.
        let _guard = snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exact.txt");
        std::fs::write(&path, "abcde").unwrap();

        assert_eq!(
            read_to_string_capped(&path, 5).unwrap().as_deref(),
            Some("abcde")
        );
    }

    /// The read itself must reject content over the cap — this holds regardless of what any
    /// separate `stat` call reported for the same path, which is the property that closes the
    /// TOCTOU gap (CWE-367) between a size check and a subsequent unbounded read.
    #[test]
    fn read_to_string_capped_rejects_content_over_cap() {
        // See the comment in `read_to_string_capped_returns_content_under_cap` on why this
        // guard is needed here.
        let _guard = snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("over.txt");
        std::fs::write(&path, "abcdef").unwrap();

        assert_eq!(read_to_string_capped(&path, 5).unwrap(), None);
    }

    #[test]
    fn read_to_string_capped_missing_path_errors() {
        // See the comment in `read_to_string_capped_returns_content_under_cap` on why this
        // guard is needed here.
        let _guard = snapshot_guard();
        assert!(read_to_string_capped(Path::new("/nonexistent/path/file.txt"), 1024).is_err());
    }

    /// How a modelled SMB client treats a flush (#2254).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Mount {
        /// A flush reaches the server, which replaces the mtime with its write time.
        Strict,
        /// `nostrictsync`: a flush is a no-op; written data reaches the server, replacing the
        /// mtime, only when a rename forces the deferred close.
        NoStrictSync,
        /// macOS `smbfs`: `F_FULLFSYNC` is unsupported, a plain `fsync` behaves as `Strict`
        /// (#2258).
        NoFullSync,
    }

    /// The step of the staging flow that fails.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        Write,
        Flush,
        PlainFlush,
        FirstRename,
        Open,
        Stamp,
        SecondRename,
    }

    #[derive(Debug, Clone, Default)]
    struct Inode {
        content: Vec<u8>,
        modified: Option<std::time::SystemTime>,
        unsent: bool,
        flushed: bool,
    }

    const STAGED: &str = "entry.tmp1";
    const RESTAGED: &str = "entry.tmp2";
    const TARGET: &str = "entry";

    struct FakeSmb {
        mount: Mount,
        fault: Option<Fault>,
        files: std::cell::RefCell<std::collections::HashMap<PathBuf, Inode>>,
    }

    struct FakeHandle<'a> {
        fs: &'a FakeSmb,
        path: PathBuf,
    }

    fn server_now() -> std::time::SystemTime {
        std::time::SystemTime::now()
    }

    impl FakeHandle<'_> {
        /// A flush the mount accepts.
        fn accepted_flush(&self) {
            let mut files = self.fs.files.borrow_mut();
            let inode = files.get_mut(&self.path).expect("open file");
            inode.flushed = true;
            if self.fs.mount != Mount::NoStrictSync {
                inode.modified = Some(server_now());
                inode.unsent = false;
            }
        }
    }

    impl FakeSmb {
        fn new(mount: Mount, fault: Option<Fault>) -> Self {
            let files = [(PathBuf::from(STAGED), Inode::default())];
            Self {
                mount,
                fault,
                files: std::cell::RefCell::new(files.into()),
            }
        }

        fn check(&self, step: Fault) -> std::io::Result<()> {
            if self.fault == Some(step) {
                return Err(std::io::Error::other("injected"));
            }
            Ok(())
        }

        fn publish(&self, modified: Option<std::time::SystemTime>) -> std::io::Result<()> {
            let paths = StagePaths {
                staged: Path::new(STAGED),
                restaged: Path::new(RESTAGED),
                target: Path::new(TARGET),
            };
            let writer = FakeHandle {
                fs: self,
                path: paths.staged.to_path_buf(),
            };
            write_and_publish(self, writer, paths, b"payload", modified)
        }

        fn names(&self) -> Vec<PathBuf> {
            self.files.borrow().keys().cloned().collect()
        }
    }

    impl Write for FakeHandle<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.fs.check(Fault::Write)?;
            let mut files = self.fs.files.borrow_mut();
            let inode = files.get_mut(&self.path).expect("open file");
            inode.content.extend_from_slice(buf);
            inode.modified = Some(server_now());
            inode.unsent = true;
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl StagedFile for FakeHandle<'_> {
        fn full_sync(&self) -> std::io::Result<()> {
            self.fs.check(Fault::Flush)?;
            if self.fs.mount == Mount::NoFullSync {
                return Err(unsupported_rejection());
            }
            self.accepted_flush();
            Ok(())
        }

        fn plain_sync(&self) -> std::io::Result<()> {
            self.fs.check(Fault::PlainFlush)?;
            self.accepted_flush();
            Ok(())
        }

        fn stamp(&self, modified: std::time::SystemTime) -> std::io::Result<()> {
            self.fs.check(Fault::Stamp)?;
            let mut files = self.fs.files.borrow_mut();
            files.get_mut(&self.path).expect("open file").modified = Some(modified);
            Ok(())
        }
    }

    impl StagingFs for FakeSmb {
        fn open_for_stamp(&self, path: &Path) -> std::io::Result<impl StagedFile> {
            self.check(Fault::Open)?;
            Ok(FakeHandle {
                fs: self,
                path: path.to_path_buf(),
            })
        }

        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.check(if to == Path::new(TARGET) {
                Fault::SecondRename
            } else {
                Fault::FirstRename
            })?;
            let mut files = self.files.borrow_mut();
            let mut inode = files.remove(from).expect("rename source");
            if std::mem::take(&mut inode.unsent) {
                inode.modified = Some(server_now());
            }
            files.insert(to.to_path_buf(), inode);
            Ok(())
        }

        fn remove(&self, path: &Path) -> std::io::Result<()> {
            self.files
                .borrow_mut()
                .remove(path)
                .map(drop)
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        }
    }

    #[test]
    fn requested_stamp_survives_smb_flush_semantics() {
        let stamp = std::time::SystemTime::UNIX_EPOCH;
        for mount in [Mount::Strict, Mount::NoStrictSync, Mount::NoFullSync] {
            let fs = FakeSmb::new(mount, None);

            fs.publish(Some(stamp)).unwrap();

            assert_eq!(fs.names(), [PathBuf::from(TARGET)], "{mount:?}");
            let target = fs.files.borrow()[Path::new(TARGET)].clone();
            assert_eq!(target.content, b"payload", "{mount:?}");
            assert_eq!(target.modified, Some(stamp), "{mount:?}");
            assert!(target.flushed, "{mount:?}");
        }
    }

    #[test]
    fn unstamped_write_succeeds_without_full_sync() {
        let fs = FakeSmb::new(Mount::NoFullSync, None);

        fs.publish(None).unwrap();

        assert!(fs.files.borrow()[Path::new(TARGET)].flushed);
    }

    #[test]
    fn failed_fallback_flush_fails_the_write() {
        let fs = FakeSmb::new(Mount::NoFullSync, Some(Fault::PlainFlush));

        let error = fs.publish(None).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert_eq!(fs.names(), Vec::<PathBuf>::new());
    }

    #[test]
    fn plain_sync_succeeds_on_a_local_file() {
        let file = tempfile::tempfile().unwrap();

        StagedFile::plain_sync(&file).unwrap();
    }

    #[test]
    fn every_failed_step_removes_both_temp_names_and_leaves_no_target() {
        let stamp = std::time::SystemTime::UNIX_EPOCH;
        for fault in [
            Fault::Write,
            Fault::Flush,
            Fault::FirstRename,
            Fault::Open,
            Fault::Stamp,
            Fault::SecondRename,
        ] {
            let fs = FakeSmb::new(Mount::Strict, Some(fault));

            assert!(fs.publish(Some(stamp)).is_err(), "{fault:?}");
            assert_eq!(fs.names(), Vec::<PathBuf>::new(), "{fault:?}");
        }
    }

    /// The second temp name is this write's only once the first rename succeeded.
    #[test]
    fn failed_first_rename_leaves_the_second_temp_name_alone() {
        let fs = FakeSmb::new(Mount::Strict, Some(Fault::FirstRename));
        fs.files
            .borrow_mut()
            .insert(PathBuf::from(RESTAGED), Inode::default());

        assert!(fs.publish(Some(std::time::SystemTime::UNIX_EPOCH)).is_err());

        assert_eq!(fs.names(), [PathBuf::from(RESTAGED)]);
    }

    #[test]
    fn staged_and_restaged_temp_names_differ() {
        let [staged, restaged] = temp_paths(Path::new("dir"), OsStr::new("entry"), 7);

        assert_ne!(staged, restaged);
    }

    #[cfg(unix)]
    #[test]
    fn stamp_handle_refuses_a_symlinked_temp_name() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::write(&real, "x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let error = OsStagingFs.open_for_stamp(&link).map(drop).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// The documented limit of a stamped [`FileMode::PreserveTarget`] write.
    #[cfg(unix)]
    #[test]
    fn stamped_write_refuses_a_mode_without_owner_read() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        if std::fs::metadata(dir.path()).unwrap().uid() == 0 {
            eprintln!("SKIPPED: root ignores file permission bits, the test is vacuous");
            return;
        }
        let path = dir.path().join("entry");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200)).unwrap();
        let options = AtomicWrite {
            mode: FileMode::PreserveTarget,
            modified: Some(std::time::SystemTime::UNIX_EPOCH),
        };

        let error = write_atomic_bytes_with(&path, b"new", options).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
    }

    /// Manifest writes carry no stamp and must keep their single rename.
    #[test]
    fn unstamped_write_renames_straight_onto_the_target() {
        // A rename onto the second temp name would fail.
        let fs = FakeSmb::new(Mount::Strict, Some(Fault::FirstRename));

        fs.publish(None).unwrap();

        assert_eq!(fs.names(), [PathBuf::from(TARGET)]);
    }

    #[cfg(unix)]
    #[test]
    fn stamped_write_preserves_a_read_only_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entry");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let stamp = std::time::SystemTime::UNIX_EPOCH;
        let options = AtomicWrite {
            mode: FileMode::PreserveTarget,
            modified: Some(stamp),
        };

        write_atomic_bytes_with(&path, b"new", options).unwrap();

        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o400);
        assert_eq!(metadata.modified().unwrap(), stamp);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn write_atomic_replaces_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "old content").unwrap();

        write_atomic(&path, "new content").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new content");
        // No stray temp file left behind after a successful write.
        let leftover: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name() != "Cargo.toml")
            .collect();
        assert!(
            leftover.is_empty(),
            "temp file must be renamed away, not left behind"
        );
    }

    #[test]
    fn write_atomic_creates_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");

        write_atomic(&path, "content").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "content");
    }

    #[test]
    fn read_to_string_capped_no_follow_reads_a_plain_file() {
        // See the comment in `read_to_string_capped_returns_content_under_cap` on why this
        // guard is needed here — this function increments the same `READ_COUNT`.
        let _guard = snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "content").unwrap();

        assert_eq!(
            read_to_string_capped_no_follow(&path, 1000).unwrap(),
            Some("content".to_string())
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_to_string_capped_no_follow_refuses_a_symlinked_path() {
        use std::os::unix::fs::symlink;

        let _guard = snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.toml");
        std::fs::write(&target, "real content").unwrap();
        let link = dir.path().join("Cargo.toml");
        symlink(&target, &link).unwrap();

        let result = read_to_string_capped_no_follow(&link, 1000);

        assert!(result.is_err(), "a symlinked path must be refused");
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(windows)]
    #[test]
    fn read_to_string_capped_no_follow_refuses_a_reparse_point() {
        use std::os::windows::fs::symlink_file;

        let _guard = snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.toml");
        std::fs::write(&target, "real content").unwrap();
        let link = dir.path().join("Cargo.toml");
        if symlink_file(&target, &link).is_err() {
            return; // creating symlinks needs a privilege this runner lacks
        }

        let read = read_to_string_capped_no_follow(&link, 1000);
        let restamp = open_for_restamp(&link);

        assert!(read.is_err(), "a reparse point must be refused");
        assert_eq!(read.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            restamp.unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_refuses_symlinked_manifest_path() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.toml");
        std::fs::write(&target, "real content").unwrap();
        let link = dir.path().join("Cargo.toml");
        symlink(&target, &link).unwrap();

        let result = write_atomic(&link, "attacker content");

        assert!(result.is_err(), "a symlinked manifest path must be refused");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "real content");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the symlink itself must be left untouched"
        );
        // No temp file created before the refusal.
        let leftover: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name();
                name != "real.toml" && name != "Cargo.toml"
            })
            .collect();
        assert!(
            leftover.is_empty(),
            "no temp file must be created before refusal"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_preserves_unix_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "old content").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        write_atomic(&path, "new content").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the original file's mode must survive the atomic rewrite"
        );
    }

    /// Security-S1 regression: the temp file must never be created at a mode wider than the
    /// original's — this test uses an original mode *wider* than the temp file's initial
    /// `0600` (`0644`) to prove the permission-copy step still widens back out correctly
    /// (not permanently stuck at `0600`), while the create-time mode itself (verified by
    /// inspection, not by this test — see the doc comment) is never `0644`-by-default.
    #[cfg(unix)]
    #[test]
    fn write_atomic_widens_permissions_when_original_is_wider_than_temp_default() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "old content").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_atomic(&path, "new content").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o644,
            "the original file's wider mode must be restored, not left at the temp file's \
             narrower creation-time mode"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_original_content_untouched_on_temp_create_failure() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(&path, "original content").unwrap();
        // Make the directory read-only so `OpenOptions::create_new` cannot create the temp
        // file at all — a portable failure injection for "the temp file could not be
        // created", proving the original manifest is never touched in that case.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();

        let result = write_atomic(&path, "new content");

        // Restore permissions so the tempdir can be cleaned up.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original content");
    }

    /// FR-018: the positive property `write_atomic`'s write-time TOCTOU window relies on —
    /// `fs::rename`'s target-side symlink is *replaced*, not followed. Exercised directly
    /// against `std::fs::rename` (not through `write_atomic`, which refuses upfront whenever
    /// `path` is already a symlink at call time — see
    /// `write_atomic_refuses_symlinked_manifest_path`) since this is an OS-level guarantee
    /// the accepted TOCTOU window relies on, not a check this crate performs itself. A future
    /// "simplification" to `fs::write` would silently lose this property.
    #[cfg(unix)]
    #[test]
    fn fs_rename_replaces_a_target_side_symlink_rather_than_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let real_target = dir.path().join("real_target.txt");
        std::fs::write(&real_target, "target content").unwrap();
        let symlink_path = dir.path().join("symlink.txt");
        std::os::unix::fs::symlink(&real_target, &symlink_path).unwrap();

        let new_path = dir.path().join("new_content.txt");
        std::fs::write(&new_path, "new content").unwrap();

        std::fs::rename(&new_path, &symlink_path).unwrap();

        assert!(
            !std::fs::symlink_metadata(&symlink_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the symlink itself must be replaced by a regular file"
        );
        assert_eq!(
            std::fs::read_to_string(&symlink_path).unwrap(),
            "new content"
        );
        assert_eq!(
            std::fs::read_to_string(&real_target).unwrap(),
            "target content",
            "the symlink's original target must never be written through"
        );
    }
}
