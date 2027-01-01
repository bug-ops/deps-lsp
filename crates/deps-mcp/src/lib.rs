//! The library behind the `deps-mcp` binary: a Model Context Protocol adapter over the
//! `deps-cli` pipeline.
//!
//! Every tool is read-only and confined to one workspace root.

#![deny(clippy::print_stdout, clippy::print_stderr)]
// A tool handler's `Send` proof walks the whole `deps-cli` check pipeline, which is deeper than
// the default limit of 128 that Rust 1.102 enforces (#2740).
#![recursion_limit = "256"]

pub mod cli;
mod failure;
mod server;
mod tools;
mod workspace;

pub use server::{ServeError, serve};
