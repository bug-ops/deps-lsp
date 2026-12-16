//! Command-line arguments.

use std::path::PathBuf;

use clap::Parser;

/// `deps-mcp` arguments.
///
/// # Examples
///
/// ```
/// use clap::Parser;
/// use deps_mcp::cli::Cli;
///
/// let cli = Cli::parse_from(["deps-mcp", "--workspace-root", "project"]);
/// assert_eq!(cli.workspace_root.as_deref(), Some(std::path::Path::new("project")));
/// ```
#[derive(Debug, Parser)]
#[command(
    name = "deps-mcp",
    version,
    about = "Model Context Protocol server over stdio for dependency-health checks",
    long_about = None
)]
pub struct Cli {
    /// The only directory tools may read. Defaults to the working directory.
    #[arg(long, value_name = "DIR")]
    pub workspace_root: Option<PathBuf>,
    /// A configuration file; relative paths resolve against the working directory.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
}
