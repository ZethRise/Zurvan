use std::fmt;
use std::path::PathBuf;

use thiserror::Error;

use crate::loader::ConfigFormat;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub field: String,

    pub message: String,
}

impl ValidationIssue {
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

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file '{}': {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("unsupported config format for '{}': {detail}", path.display())]
    UnsupportedFormat { path: PathBuf, detail: String },

    #[error("{}", format_parse_error(*format, *line, *column, message))]
    Parse {
        format: ConfigFormat,
        line: Option<usize>,
        column: Option<usize>,
        message: String,
    },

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
