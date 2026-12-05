//! Ferrogate binary entry point.

#![forbid(unsafe_code)]

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use ferrogate::cli::{Cli, Command, LogFormatArg};
use ferrogate::config::{
    ValidationMode, load_file, render_load_error, render_redacted_toml, render_validation_report,
    validate,
};
use ferrogate::observability::logging::init_logging;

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
        Command::Run { config } => cmd_run(&config, cli.log_format, cli.log_level.as_deref()),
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

fn cmd_run(
    path: &Path,
    log_format_override: Option<LogFormatArg>,
    log_level_override: Option<&str>,
) -> ExitCode {
    let loaded = match load_and_validate(path, ValidationMode::Run) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };

    let format = log_format_override.map_or(loaded.config.logging.format, Into::into);
    let level = log_level_override.unwrap_or(&loaded.config.logging.level);

    if let Err(err) = init_logging(format, level) {
        let _ = writeln!(
            std::io::stderr(),
            "error: failed to initialize logging: {err}"
        );
        return ExitCode::from(EXIT_RUNTIME_ERROR);
    }

    tracing::info!(
        config = %loaded.path.display(),
        upstreams = loaded.config.upstreams.len(),
        routes = loaded.config.routes.len(),
        "configuration loaded"
    );

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "error: failed to create async runtime: {err}"
            );
            return ExitCode::from(EXIT_RUNTIME_ERROR);
        }
    };

    let (exit_code, immediate_exit) = runtime.block_on(async move {
        let cancel = tokio_util::sync::CancellationToken::new();
        let running = match ferrogate::server::run::start_proxy_with_path(
            &loaded.config,
            Some(loaded.path.clone()),
            &cancel,
        ) {
            Ok(running) => running,
            Err(err) => {
                tracing::error!(error = %err, "failed to start proxy server");
                return (ExitCode::from(EXIT_RUNTIME_ERROR), false);
            }
        };

        let signal = wait_for_shutdown_and_reload(running.tls_config.as_ref()).await;
        tracing::info!(
            event = "shutdown_initiated",
            signal,
            "shutdown signal received"
        );
        let drain_timeout = running.admin_state.config.load().server.drain_timeout;
        let outcome = running
            .shutdown_gracefully(signal, drain_timeout, wait_for_second_termination_signal())
            .await;

        let code = if outcome.immediate_exit {
            ExitCode::from(EXIT_RUNTIME_ERROR)
        } else {
            ExitCode::from(EXIT_OK)
        };
        (code, outcome.immediate_exit)
    });

    if immediate_exit {
        runtime.shutdown_background();
    }
    exit_code
}

async fn wait_for_shutdown_and_reload(
    tls_config: Option<&ferrogate::tls::ReloadableTlsConfig>,
) -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = async {
                    match sigint.as_mut() {
                        Some(sig) => sig.recv().await,
                        None => std::future::pending().await,
                    }
                } => return "SIGINT",
                _ = async {
                    match sigterm.as_mut() {
                        Some(sig) => sig.recv().await,
                        None => std::future::pending().await,
                    }
                } => return "SIGTERM",
                _ = async {
                    match sighup.as_mut() {
                        Some(sig) => sig.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some(tls) = tls_config
                        && tls.config().reload_on_sighup
                    {
                        match tls.reload() {
                            Ok(()) => tracing::info!(event = "cert_reloaded", "TLS certificate reloaded"),
                            Err(err) => tracing::error!(
                                error = %err,
                                "failed to reload TLS certificates on SIGHUP; keeping previous certificates"
                            ),
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tls_config;
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}

async fn wait_for_second_termination_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = async {
                match sigint.as_mut() {
                    Some(sig) => sig.recv().await,
                    None => std::future::pending().await,
                }
            } => "SIGINT",
            _ = async {
                match sigterm.as_mut() {
                    Some(sig) => sig.recv().await,
                    None => std::future::pending().await,
                }
            } => "SIGTERM",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}
