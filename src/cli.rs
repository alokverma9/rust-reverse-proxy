//! Command-line interface definitions for Ferrogate.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::config::model::LogFormat;

/// Top-level Ferrogate CLI arguments.
#[derive(Debug, Parser)]
#[command(
    name = "ferrogate",
    version,
    about = "Ferrogate reverse proxy and API gateway"
)]
pub struct Cli {
    /// Override log output format (`json` or `pretty`).
    #[arg(long, global = true, value_enum)]
    pub log_format: Option<LogFormatArg>,

    /// Override log filter directive (e.g. `info`, `debug`, `ferrogate=trace`).
    #[arg(long, global = true)]
    pub log_level: Option<String>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// CLI log format argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormatArg {
    /// Structured JSON lines.
    Json,
    /// Human-readable pretty output.
    Pretty,
}

impl From<LogFormatArg> for LogFormat {
    fn from(arg: LogFormatArg) -> Self {
        match arg {
            LogFormatArg::Json => Self::Json,
            LogFormatArg::Pretty => Self::Pretty,
        }
    }
}

/// Available CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the Ferrogate proxy server.
    Run {
        /// Path to the TOML configuration file.
        #[arg(short = 'c', long, env = "FERROGATE_CONFIG")]
        config: PathBuf,
    },
    /// Validate a configuration file and exit without starting the server.
    Check {
        /// Path to the TOML configuration file.
        #[arg(short = 'c', long, env = "FERROGATE_CONFIG")]
        config: PathBuf,
    },
    /// Print the effective configuration with defaults applied and secrets redacted.
    PrintConfig {
        /// Path to the TOML configuration file.
        #[arg(short = 'c', long, env = "FERROGATE_CONFIG")]
        config: PathBuf,
    },
    /// Print version information and exit.
    Version,
}
