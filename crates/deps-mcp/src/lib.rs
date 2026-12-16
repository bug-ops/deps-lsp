//! The library behind the `deps-mcp` binary: a Model Context Protocol adapter over the
//! `deps-cli` pipeline.
//!
//! Every tool is read-only and confined to one workspace root.

#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod cli;
mod failure;
mod server;
mod tools;
mod workspace;

pub use server::{ServeError, serve};
