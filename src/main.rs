//! Ferrogate binary entry point.

#![forbid(unsafe_code)]

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use ferrogate::cli::{Cli, Command};
use ferrogate::config::{
    ValidationMode, load_file, render_load_error, render_redacted_toml, render_validation_report,
    validate,
};

const EXIT_OK: u8 = 0;
const EXIT_RUNTIME_ERROR: u8 = 1;
const EXIT_CONFIG_ERROR: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Version => {
            let _ = writeln!(std::io::stdout(), "ferrogate {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(EXIT_OK)
        }
        Command::Check { config } => cmd_check(&config),
        Command::PrintConfig { config } => cmd_print_config(&config),
        Command::Run { config } => cmd_run(&config),
    }
}

fn load_and_validate(
    path: &Path,
    mode: ValidationMode,
) -> Result<ferrogate::config::LoadedConfig, ExitCode> {
    let loaded = match load_file(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            let rendered = render_load_error(&err);
            let _ = writeln!(std::io::stderr(), "{rendered}");
            return Err(ExitCode::from(EXIT_CONFIG_ERROR));
        }
    };

    let report = validate(&loaded.config, mode);
    if !report.diagnostics.is_empty() {
        let rendered = render_validation_report(&loaded.path, &loaded.source, &report);
        let _ = writeln!(std::io::stderr(), "{rendered}");
    }

    if report.has_errors() {
        return Err(ExitCode::from(EXIT_CONFIG_ERROR));
    }

    Ok(loaded)
}

fn cmd_check(path: &Path) -> ExitCode {
    match load_and_validate(path, ValidationMode::Check) {
        Ok(_) => {
            let _ = writeln!(
                std::io::stdout(),
                "configuration `{}` is valid",
                path.display()
            );
            ExitCode::from(EXIT_OK)
        }
        Err(code) => code,
    }
}

fn cmd_print_config(path: &Path) -> ExitCode {
    let loaded = match load_and_validate(path, ValidationMode::Check) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };

    match render_redacted_toml(&loaded.config) {
        Ok(toml_text) => {
            let _ = std::io::stdout().write_all(toml_text.as_bytes());
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "error: failed to serialize config: {err}"
            );
            ExitCode::from(EXIT_RUNTIME_ERROR)
        }
    }
}

fn cmd_run(path: &Path) -> ExitCode {
    let _loaded = match load_and_validate(path, ValidationMode::Run) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };
    ExitCode::from(EXIT_OK)
}
