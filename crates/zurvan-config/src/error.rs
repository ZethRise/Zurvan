//! Error types with line/column diagnostics and structured validation issues.

use std::fmt;
use std::path::PathBuf;

use thiserror::Error;

use crate::loader::ConfigFormat;

/// A single semantic or cross-reference validation failure in a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    /// Logical path to the offending field (e.g., `route.rules[0].outbound`).
    pub field: String,
    /// Human-readable description of what is invalid.
    pub message: String,
}

impl ValidationIssue {
    /// Creates a new validation issue.
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

/// Errors produced when loading, parsing, or validating a Zurvan configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to read configuration file from disk.
    #[error("failed to read config file '{}': {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Failed to determine config format from file extension or content.
    #[error("unsupported config format for '{}': {detail}", path.display())]
    UnsupportedFormat { path: PathBuf, detail: String },

    /// Syntax or schema deserialization error with optional line and column coordinates.
    #[error("{}", format_parse_error(*format, *line, *column, message))]
    Parse {
        format: ConfigFormat,
        line: Option<usize>,
        column: Option<usize>,
        message: String,
    },

    /// One or more semantic cross-validation errors.
    #[error("configuration validation failed with {} error(s):\n{}", .0.len(), format_issues(.0))]
    Validation(Vec<ValidationIssue>),
}

fn format_parse_error(
    format: ConfigFormat,
    line: Option<usize>,
    column: Option<usize>,
    message: &str,
) -> String {
    match (line, column) {
        (Some(l), Some(c)) => format!("{format} parse error at line {l}, column {c}: {message}"),
        (Some(l), None) => format!("{format} parse error at line {l}: {message}"),
        _ => format!("{format} parse error: {message}"),
    }
}

fn format_issues(issues: &[ValidationIssue]) -> String {
    issues
        .iter()
        .enumerate()
        .map(|(idx, issue)| format!("  {}. {issue}", idx + 1))
        .collect::<Vec<_>>()
        .join("\n")
}
