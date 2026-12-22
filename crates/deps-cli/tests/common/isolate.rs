//! Keeps a spawned `deps-cli` off the shared per-user disk cache (#2610).
//!
//! Included with `#[path = "common/isolate.rs"] mod isolate;`.

#![expect(clippy::expect_used, reason = "test code")]

use std::ops::{Deref, DerefMut};
use std::process::Command;

/// A command with the per-user directories it was given, removed when it is dropped.
pub(crate) struct Isolated<C> {
    command: C,
    _home: tempfile::TempDir,
}

impl<C> Deref for Isolated<C> {
    type Target = C;

    fn deref(&self) -> &C {
        &self.command
    }
}

impl<C> DerefMut for Isolated<C> {
    fn deref_mut(&mut self) -> &mut C {
        &mut self.command
    }
}

/// A `deps-cli` command whose home and cache roots on every platform are a fresh directory, so
/// no run reads what another stored. A later `.env` call on the command overrides any of them.
///
/// `C` is `std::process::Command` or its `tokio` counterpart.
pub(crate) fn deps_cli<C: From<Command>>() -> Isolated<C> {
    let home = tempfile::tempdir().expect("home dir");
    let mut command = Command::new(env!("CARGO_BIN_EXE_deps-cli"));
    command
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        // The Windows cache root is never created, so it has to exist already.
        .env("LOCALAPPDATA", home.path());
    Isolated {
        command: command.into(),
        _home: home,
    }
}
