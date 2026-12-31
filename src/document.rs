use crate::{
    Location, Result,
    parser::{self, Condition, Keyword, Parsed},
};
use std::{fmt, path::PathBuf};

/// One configuration source with directives in source order.
#[derive(Clone, Debug)]
pub struct Document {
    /// Source name used in diagnostics.
    pub path: PathBuf,
    /// Original source including comments, indentation and line endings.
    pub text: String,
    /// Parsed directives without blank lines or standalone comments.
    pub directives: Vec<Directive>,
}

impl fmt::Display for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl Document {
    /// Parses a source without reading includes or evaluating conditions.
    /// Unknown keywords are retained for ordered `IgnoreUnknown` processing.
    ///
    /// # Errors
    /// Returns a located error for malformed syntax, wrong argument counts or invalid ports.
    /// `Port` accepts numbers from 1 through 65535 and the built-in service names
    /// `ssh`, `http` and `https` without consulting the system service database.
    pub fn parse(path: impl Into<PathBuf>, text: impl Into<String>) -> Result<Self> {
        let path = path.into();
        let text = text.into();
        let mut directives = Vec::new();
        let mut offset = 0;
        for (index, raw) in text.split_inclusive('\n').enumerate() {
            let start = offset;
            offset += raw.len();
            let line = raw.trim_end_matches(['\r', '\n']);
            let body = line.trim_start_matches([' ', '\t', '\r']);
            if body.is_empty() || body.starts_with('#') {
                continue;
            }
            let indent = line.len() - body.len();
            let location = Location {
                path: path.clone(),
                line: index + 1,
                column: indent + 1,
                span: start + indent..start + line.len(),
            };
            directives.push(parser::parse_line(body, location)?);
        }
        Ok(Self {
            path,
            text,
            directives,
        })
    }

    /// Iterates over sections in source order, omitting an empty global prefix.
    /// Includes remain in their containing section and are never expanded.
    pub fn sections(&self) -> impl Iterator<Item = Section<'_>> {
        self.directives
            .chunk_by(|_, next| !matches!(next.keyword.as_str(), "host" | "match"))
            .map(|chunk| {
                let first = &chunk[0];
                let (kind, header, directives) = match first.keyword.as_str() {
                    "host" => (SectionKind::Host(&first.args), Some(first), &chunk[1..]),
                    "match" => (SectionKind::Match(&first.args), Some(first), &chunk[1..]),
                    _ => (SectionKind::Global, None, chunk),
                };
                Section {
                    kind,
                    header,
                    directives,
                }
            })
    }
}

/// A borrowed section of a single configuration source.
#[derive(Clone, Copy, Debug)]
pub struct Section<'a> {
    /// Scope and decoded header arguments.
    pub kind: SectionKind<'a>,
    /// Statements following the header up to the next section, possibly empty.
    pub directives: &'a [Directive],
    /// Original header with its source location, absent for global statements.
    pub header: Option<&'a Directive>,
}

/// The scope introduced by a section header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionKind<'a> {
    /// Statements before the first header.
    Global,
    /// Patterns from a Host header.
    Host(&'a [String]),
    /// Decoded arguments from a Match header.
    Match(&'a [String]),
}

/// A single configuration statement.
#[derive(Clone, Debug)]
pub struct Directive {
    /// Lowercase keyword with aliases mapped to their canonical spelling.
    pub keyword: String,
    /// Decoded arguments, or a single raw tail for commands.
    pub args: Vec<String>,
    /// Source position for diagnostics and slicing the original text.
    pub location: Location,
    /// Recognition status before evaluating conditions or includes.
    pub status: KeywordStatus,
    pub(crate) kind: Keyword,
    pub(crate) parsed: Parsed,
}

impl Directive {
    pub(crate) fn conditions(&self) -> &[Condition] {
        match &self.parsed {
            Parsed::Match(conditions) => conditions,
            _ => &[],
        }
    }
}

/// Keyword support in the portable configuration dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeywordStatus {
    /// Portable option, including optional GSSAPI and PKCS#11 features.
    Active,
    /// Deprecated, ignored or unconditionally unsupported by portable OpenSSH.
    Ignored,
    /// Platform-specific option such as Apple's `UseKeychain`.
    Unsupported,
    /// Unrecognized spelling subject to `IgnoreUnknown` during evaluation.
    Unknown,
}
