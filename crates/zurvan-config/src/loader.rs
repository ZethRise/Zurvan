use std::fmt;
use std::path::Path;

use crate::error::ConfigError;
use crate::schema::Config;
use crate::validate::validate_config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Toml,
    Json,
    Yaml,
}

impl ConfigFormat {
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "toml" => Some(Self::Toml),
            "json" => Some(Self::Json),
            "yaml" | "yml" => Some(Self::Yaml),
            _ => None,
        }
    }

    pub fn sniff(content: &str) -> Self {
        let trimmed = content.trim_start();
        if trimmed.starts_with('{') {
            return Self::Json;
        }

        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                return Self::Toml;
            }
            if line.starts_with("---") {
                return Self::Yaml;
            }
            if let Some((key, _)) = line.split_once('=')
                && !key.contains(':')
            {
                return Self::Toml;
            }
            if line.contains(':') {
                return Self::Yaml;
            }
        }
        Self::Toml
    }
}

impl fmt::Display for ConfigFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml => f.write_str("TOML"),
            Self::Json => f.write_str("JSON"),
            Self::Yaml => f.write_str("YAML"),
        }
    }
}

pub fn load_from_file(
    path: impl AsRef<Path>,
    explicit_format: Option<ConfigFormat>,
) -> Result<Config, ConfigError> {
    let path = path.as_ref();
    let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let format = match explicit_format {
        Some(fmt) => fmt,
        None => {
            if let Some(fmt) = ConfigFormat::from_path(path) {
                fmt
            } else {
                if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                    return Err(ConfigError::UnsupportedFormat {
                        path: path.to_path_buf(),
                        detail: format!(
                            "unrecognized extension '.{ext}' (expected .toml, .json, .yaml, or .yml)"
                        ),
                    });
                }
                ConfigFormat::sniff(&content)
            }
        }
    };

    load_from_str(&content, Some(format))
}

pub fn load_from_str(
    content: &str,
    explicit_format: Option<ConfigFormat>,
) -> Result<Config, ConfigError> {
    let format = explicit_format.unwrap_or_else(|| ConfigFormat::sniff(content));
    let config = parse_from_str(content, format)?;
    validate_config(&config)?;
    Ok(config)
}

pub fn parse_from_str(content: &str, format: ConfigFormat) -> Result<Config, ConfigError> {
    match format {
        ConfigFormat::Toml => toml::from_str::<Config>(content).map_err(|err| {
            let (line, column) = err.span().map_or((None, None), |span| {
                byte_offset_to_line_col(content, span.start)
            });
            ConfigError::Parse {
                format,
                line,
                column,
                message: err.message().to_owned(),
            }
        }),
        ConfigFormat::Json => {
            serde_json::from_str::<Config>(content).map_err(|err| ConfigError::Parse {
                format,
                line: Some(err.line()),
                column: Some(err.column()),
                message: err.to_string(),
            })
        }
        ConfigFormat::Yaml => serde_yaml::from_str::<Config>(content).map_err(|err| {
            let (line, column) = err
                .location()
                .map_or((None, None), |loc| (Some(loc.line()), Some(loc.column())));
            ConfigError::Parse {
                format,
                line,
                column,
                message: err.to_string(),
            }
        }),
    }
}

fn byte_offset_to_line_col(input: &str, byte_offset: usize) -> (Option<usize>, Option<usize>) {
    let clamped = byte_offset.min(input.len());
    let prefix = &input[..clamped];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map_or(0, |pos| pos + 1);
    let column = prefix[line_start..].chars().count() + 1;
    (Some(line), Some(column))
}
