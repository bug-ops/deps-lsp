# Step 7: Implement the Lock File Provider

Create lock file parser in `lockfile.rs`:

```rust
//! Lock file parsing for {Ecosystem}.

use std::path::{Path, PathBuf};

use deps_core::ecosystem::BoxFuture;
use deps_core::lockfile::{
    LockFileProvider, ResolvedPackage, ResolvedPackages, ResolvedSource,
    locate_lockfile_for_manifest, read_and_parse_packages,
};
use url::Url;

/// Lock file parser for {Ecosystem}.
pub struct {Ecosystem}LockfileParser;

impl LockFileProvider for {Ecosystem}LockfileParser {
    fn locate_lockfile(&self, manifest_uri: &Url) -> Option<PathBuf> {
        locate_lockfile_for_manifest(manifest_uri, &["{lockfile_name}"])
    }

    // Optional: override `locate_lockfile_with_gaps` when discovery walks directories whose
    // failures or truncation (`fs_probe::WalkGaps`) must surface as `LockfileLoad::Failed`
    // (through `deps_engine::classify::resolved::load_resolved_versions_with_gaps`) rather than
    // silently reporting the lock file absent.

    fn parse_lockfile<'a>(
        &'a self,
        lockfile_path: &'a Path,
    ) -> BoxFuture<'a, deps_core::error::Result<ResolvedPackages>> {
        Box::pin(async move {
            // `read_and_parse_packages` caps reads at `MAX_LOCKFILE_BYTES` (32 MiB) and runs on
            // the blocking-thread pool so large lock files never stall tokio workers.
            read_and_parse_packages(lockfile_path, "{lockfile_name}", parse_lock_content).await
        })
    }
}

fn parse_lock_content(content: String) -> deps_core::error::Result<ResolvedPackages> {
    let mut packages = ResolvedPackages::new();

    // TODO: Parse lock file and call packages.insert(ResolvedPackage { ... })
    let _ = content;

    Ok(packages)
}
```

