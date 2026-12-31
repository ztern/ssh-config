//! Parse SSH client configuration and resolve options for individual hosts.
//! A query applies explicit overrides before reading file options. Each query
//! starts with fresh state, while the original documents remain available.
//!
//! ```
//! use ssh_config::SshConfig;
//!
//! let config = SshConfig::parse("Host build\n  User ci\n  Port 2222\n")?;
//! assert_eq!(config.resolve("build")?.port, 2222);
//! assert_eq!(config.query("build").port(2200).resolve()?.port, 2200);
//! # Ok::<(), ssh_config::Error>(())
//! ```
#![forbid(unsafe_code)]

mod error;
pub use error::{Error, ErrorKind, Location, Result};

/// Parsed SSH configuration documents.
pub mod document;
pub use document::{Section, SectionKind};

/// Types for resolved SSH options.
pub mod options;
pub use options::{Origin, Proxy, ResolvedHost, SessionType};

mod pattern;

mod algorithms;
mod expand;
mod parser;

mod config;
pub use config::{Aliases, SshConfig};

mod evaluate;
mod query;
pub use query::Query;

pub mod source;
