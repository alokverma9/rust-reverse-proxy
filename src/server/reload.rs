//! Atomic configuration reload pipeline shared by `SIGHUP` and the admin API.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use arc_swap::ArcSwap;

use crate::config::{
    Config, ReloadErrorDetail, diff_config_sections, load_and_validate_for_reload,
};
use crate::health::HealthCheckerSupervisor;
use crate::observability::metrics::record_config_reload;
use crate::tls::ReloadableTlsConfig;
use crate::upstream::{Pool, RuntimeState, SharedState};

/// Outcome returned by [`ConfigReloader::reload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// New configuration passed validation and was swapped atomically.
    Applied(ReloadApplied),
    /// Load, validation, or runtime construction failed; previous config kept active.
    Rejected(Vec<ReloadErrorDetail>),
    /// Another reload is already executing.
    InProgress,
}

/// Summary of an applied configuration reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadApplied {
    /// Sections whose live configuration changed.
    pub changed: Vec<&'static str>,
    /// Fields that changed on disk but require a process restart.
    pub restart_required: Vec<&'static str>,
    /// Reload duration in milliseconds.
    pub duration_ms: u64,
    /// Monotonic configuration generation after the swap.
    pub generation: u64,
}

struct ReloadGuard<'a>(&'a AtomicBool);

impl Drop for ReloadGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Coordinates atomic `load -> validate -> build -> swap` reloads across
/// `SIGHUP` and `POST /admin/v1/config/reload`.
#[derive(Debug)]
pub struct ConfigReloader {
    shared_state: SharedState,
    config: Arc<ArcSwap<Config>>,
    config_path: Option<PathBuf>,
    tls_config: Option<ReloadableTlsConfig>,
    health_supervisor: Option<Arc<HealthCheckerSupervisor>>,
    reload_in_progress: AtomicBool,
    generation: Arc<AtomicU64>,
}

impl ConfigReloader {
    /// Create a new [`ConfigReloader`] sharing the active runtime state and config handles.
    #[must_use]
    pub fn new(
        shared_state: SharedState,
        config: Arc<ArcSwap<Config>>,
        config_path: Option<PathBuf>,
        tls_config: Option<ReloadableTlsConfig>,
        health_supervisor: Option<Arc<HealthCheckerSupervisor>>,
        generation: Arc<AtomicU64>,
    ) -> Self {
        Self {
            shared_state,
            config,
            config_path,
            tls_config,
            health_supervisor,
            reload_in_progress: AtomicBool::new(false),
            generation,
        }
    }

    /// Current configuration generation counter.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Execute the reload pipeline from disk, serializing concurrent reloads.
    ///
    /// When `from_sighup` is `true`, TLS certificate reload respects `tls.reload_on_sighup`.
    pub async fn reload(&self, from_sighup: bool) -> ReloadOutcome {
        if self
            .reload_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return ReloadOutcome::InProgress;
        }
        let _guard = ReloadGuard(&self.reload_in_progress);
        let started = Instant::now();

        let Some(path) = self.config_path.clone() else {
            return self.handle_pathless_reload(from_sighup, started);
        };

        let loaded =
            match tokio::task::spawn_blocking(move || load_and_validate_for_reload(&path)).await {
                Ok(Ok(cfg)) => cfg,
                Ok(Err(errors)) => return reject_reload(errors),
                Err(err) => {
                    return reject_single("config", format!("reload task failed: {err}"));
                }
            };

        let prev_runtime = self.shared_state.load_full();
        let new_runtime =
            match RuntimeState::from_config_with_previous(&loaded.config, Some(&prev_runtime)) {
                Ok(rt) => rt,
                Err(err) => return reject_single("upstreams", err.to_string()),
            };

        if let (Some(tls_cfg), Some(reloadable)) = (&loaded.config.tls, &self.tls_config)
            && (!from_sighup || tls_cfg.reload_on_sighup)
        {
            if let Err(err) = reloadable.reload() {
                return reject_single("tls", err.to_string());
            }
            tracing::info!(event = "cert_reloaded", "TLS certificate reloaded");
        }

        let prev_cfg = self.config.load();
        let diff = diff_config_sections(&prev_cfg, &loaded.config);
        if !diff.restart_required.is_empty() {
            tracing::warn!(
                event = "config_reload_restart_required",
                fields = ?diff.restart_required,
                "changed configuration fields require a restart to take effect"
            );
        }

        let new_runtime = Arc::new(new_runtime);
        let new_pools: Vec<Arc<Pool>> = new_runtime.pools().cloned().collect();
        self.shared_state.store(new_runtime);
        self.config.store(Arc::new(loaded.config));
        if let Some(ref supervisor) = self.health_supervisor {
            supervisor.reconcile(&new_pools).await;
        }
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;

        record_config_reload(true);
        tracing::info!(
            event = "config_reload_applied",
            generation,
            changed = ?diff.changed,
            restart_required = ?diff.restart_required,
            "configuration reloaded"
        );

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        ReloadOutcome::Applied(ReloadApplied {
            changed: diff.changed,
            restart_required: diff.restart_required,
            duration_ms,
            generation,
        })
    }

    fn handle_pathless_reload(&self, from_sighup: bool, started: Instant) -> ReloadOutcome {
        if from_sighup
            && let Some(tls) = &self.tls_config
            && tls.config().reload_on_sighup
        {
            return match tls.reload() {
                Ok(()) => {
                    tracing::info!(event = "cert_reloaded", "TLS certificate reloaded");
                    let duration_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    ReloadOutcome::Applied(ReloadApplied {
                        changed: vec!["tls"],
                        restart_required: Vec::new(),
                        duration_ms,
                        generation: self.generation(),
                    })
                }
                Err(err) => reject_single("tls", err.to_string()),
            };
        }
        reject_single("config", "server was started without a config file path")
    }
}

fn reject_single(path: &str, message: impl Into<String>) -> ReloadOutcome {
    reject_reload(vec![ReloadErrorDetail {
        path: path.to_owned(),
        line: None,
        column: None,
        message: message.into(),
        hint: None,
    }])
}

fn reject_reload(errors: Vec<ReloadErrorDetail>) -> ReloadOutcome {
    record_config_reload(false);
    tracing::error!(
        event = "config_reload_failed",
        errors = errors.len(),
        "configuration reload rejected; keeping previous configuration"
    );
    ReloadOutcome::Rejected(errors)
}
