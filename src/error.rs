use std::{fmt, ops::Range, path::PathBuf};

/// Result of parsing or evaluating SSH configuration.
pub type Result<T> = std::result::Result<T, Error>;

/// Position of a directive within its original source.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Location {
    /// Source file name.
    pub path: PathBuf,
    /// One-based line number.
    pub line: usize,
    /// One-based byte column of the keyword.
    pub column: usize,
    /// Byte range from the keyword through the line, excluding the line ending.
    pub span: Range<usize>,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.path.display(), self.line, self.column)
    }
}

/// Category of a configuration error.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ErrorKind {
    /// A source could not be read.
    Io,
    /// Malformed configuration syntax.
    Syntax,
    /// A required argument is missing.
    MissingArgument,
    /// An invalid port number.
    InvalidPort,
    /// An invalid option value.
    InvalidValue,
    /// An unrecognized keyword was not ignored.
    UnknownKeyword,
    /// An option is unavailable on this platform.
    Unsupported,
    /// An include exceeded the nesting limit.
    IncludeDepth,
    /// Evaluation requires additional context.
    MissingContext,
    /// A token or variable could not be expanded.
    Expansion,
    /// Configuration refused the connection.
    Refused,
}

/// A diagnostic with source and include information when available.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Error {
    /// Machine-readable category.
    pub kind: ErrorKind,
    /// Directive that caused the error.
    pub location: Option<Box<Location>>,
    /// Include directives leading to the failing source.
    pub include_chain: Vec<Location>,
    /// Human-readable diagnostic.
    pub message: String,
}

impl std::error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(location) = &self.location {
            write!(f, "{location}: ")?;
        }
        f.write_str(&self.message)?;
        for location in &self.include_chain {
            write!(f, "\n  included from {location}")?;
        }
        Ok(())
    }
}

impl Error {
    /// Creates a diagnostic without a source location.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            location: None,
            include_chain: Vec::new(),
            message: message.into(),
        }
    }

    /// Supplies a location if the error does not already have one.
    pub fn at(mut self, location: &Location) -> Self {
        self.location
            .get_or_insert_with(|| Box::new(location.clone()));
        self
    }
}
