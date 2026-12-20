//! toren-prowl: project search for AI coding tools, with secrets masked.
//!
//! The library exposes the same building blocks as the CLI: workspace-confined
//! file reading, ripgrep-backed search with a plain-walk fallback, secret
//! masking, an MCP stdio server, and coding-tool wiring.

use std::fmt;
use std::io;

pub mod cli;
pub mod mcp;
pub mod search;
pub mod secrets;
pub mod wire;
pub mod workspace;

pub(crate) mod json;
pub(crate) mod util;

pub use cli::{run, run_with_io, CLI_USAGE};
pub use mcp::MCPServer;
pub use search::{Hit, SearchOptions};
pub use secrets::{mask_secrets, MaskReport};
pub use wire::{supported_tools, tool_status, unwire_tools, wire_tools, ToolWireTarget};
pub use workspace::{open_workspace, Workspace, MAX_FILE_BYTES, MAX_READ_LINES};

/// The prowl version.
pub const VERSION: &str = "0.2.0";

/// Error type returned by the library API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProwlError(pub String);

impl ProwlError {
    pub fn new(message: impl Into<String>) -> Self {
        ProwlError(message.into())
    }
}

impl fmt::Display for ProwlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProwlError {}

impl From<String> for ProwlError {
    fn from(s: String) -> Self {
        ProwlError(s)
    }
}

impl From<&str> for ProwlError {
    fn from(s: &str) -> Self {
        ProwlError(s.to_string())
    }
}

impl From<io::Error> for ProwlError {
    fn from(e: io::Error) -> Self {
        ProwlError(e.to_string())
    }
}

impl From<regex::Error> for ProwlError {
    fn from(e: regex::Error) -> Self {
        ProwlError(e.to_string())
    }
}

/// Library result type.
pub type Result<T> = std::result::Result<T, ProwlError>;

#[cfg(test)]
pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
